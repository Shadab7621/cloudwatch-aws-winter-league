import * as cdk from 'aws-cdk-lib/core';
import { Construct } from 'constructs';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as lambdaNode from 'aws-cdk-lib/aws-lambda-nodejs';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subs from 'aws-cdk-lib/aws-sns-subscriptions';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as cwActions from 'aws-cdk-lib/aws-cloudwatch-actions';
import * as path from 'node:path';
import { HUB_BUS_NAME } from './config';

/**
 * Hub region (ap-south-1): the central event bus every spoke forwards to.
 * Day 1 also adds a log group that captures every event so the spoke
 * forwarding can be tested before the remediator exists.
 */
export class HubStack extends cdk.Stack {
  public readonly bus: events.EventBus;
  public readonly auditTable: dynamodb.Table;
  public readonly dlq: sqs.Queue;
  public readonly remediator: lambdaNode.NodejsFunction;

  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    this.bus = new events.EventBus(this, 'HubBus', { eventBusName: HUB_BUS_NAME });

    const capture = new logs.LogGroup(this, 'EventCapture', {
      logGroupName: '/cloudwatch/hub-event-capture',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // ---- Audit trail: every detect, fix, failure and verification ----
    this.auditTable = new dynamodb.Table(this, 'AuditTable', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      timeToLiveAttribute: 'ttl',
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // ---- Remediator: reverts the change in the region it came from ----
    const dlq = this.dlq = new sqs.Queue(this, 'RemediatorDlq', {
      retentionPeriod: cdk.Duration.days(4),
      enforceSSL: true,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    this.remediator = new lambdaNode.NodejsFunction(this, 'Remediator', {
      entry: path.join(__dirname, '../lambda/remediator/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      memorySize: 256,
      timeout: cdk.Duration.seconds(30),
      logRetention: logs.RetentionDays.ONE_WEEK,
      environment: { TABLE_NAME: this.auditTable.tableName, DRY_RUN: 'false' },
      bundling: { minify: true, sourceMap: false, target: 'node22' },
    });
    this.auditTable.grantReadWriteData(this.remediator);
    this.remediator.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:PutBucketPublicAccessBlock', 's3:GetBucketPublicAccessBlock', 's3:GetBucketTagging'],
      resources: ['arn:aws:s3:::*'],
    }));
    this.remediator.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ec2:DescribeSecurityGroups', 'ec2:RevokeSecurityGroupIngress'],
      resources: ['*'],
    }));
    // Point-in-time recovery for tables in the spoke regions (it only ever switches backups on).
    this.remediator.addToRolePolicy(new iam.PolicyStatement({
      actions: ['dynamodb:DescribeTable', 'dynamodb:DescribeContinuousBackups', 'dynamodb:UpdateContinuousBackups', 'dynamodb:ListTagsOfResource'],
      resources: [`arn:aws:dynamodb:*:${this.account}:table/*`],
    }));

    // ---- Alarms: a failed remediation must never go unnoticed ----
    // The email address is passed at deploy time (-c alertEmail=...) so it is never stored in git.
    const alarmTopic = new sns.Topic(this, 'AlarmTopic', { enforceSSL: true });
    const alertEmail = this.node.tryGetContext('alertEmail');
    if (alertEmail) alarmTopic.addSubscription(new subs.EmailSubscription(String(alertEmail)));
    const alarmAction = new cwActions.SnsAction(alarmTopic);

    new cloudwatch.Alarm(this, 'DlqNotEmpty', {
      alarmDescription: 'CloudWatch: a compliance event could not be remediated and sits in the dead-letter queue',
      metric: dlq.metricApproximateNumberOfMessagesVisible({ period: cdk.Duration.minutes(1) }),
      threshold: 1,
      evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(alarmAction);

    new cloudwatch.Alarm(this, 'RemediatorErrors', {
      alarmDescription: 'CloudWatch: the remediator Lambda threw an error',
      metric: this.remediator.metricErrors({ period: cdk.Duration.minutes(5) }),
      threshold: 1,
      evaluationPeriods: 1,
      comparisonOperator: cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(alarmAction);

    new events.Rule(this, 'RemediateOnCompliance', {
      eventBus: this.bus,
      description: 'CloudWatch: send Config compliance changes to the remediator',
      eventPattern: { source: ['aws.config'], detailType: ['Config Rules Compliance Change'] },
      targets: [new targets.LambdaFunction(this.remediator, { deadLetterQueue: dlq, retryAttempts: 2 })],
    });

    // The one-minute scanner in each spoke reports what it finds straight to the same remediator.
    new events.Rule(this, 'RemediateOnScan', {
      eventBus: this.bus,
      description: 'CloudWatch: send scanner findings and heartbeats to the remediator',
      eventPattern: { source: ['cloudwatch.scanner'], detailType: ['Scanner Finding', 'Scanner Heartbeat'] },
      targets: [new targets.LambdaFunction(this.remediator, { deadLetterQueue: dlq, retryAttempts: 2 })],
    });

    new events.Rule(this, 'CaptureAll', {
      eventBus: this.bus,
      description: 'CloudWatch: capture every forwarded spoke event (test and audit aid)',
      eventPattern: { account: [this.account] },
      targets: [new targets.CloudWatchLogGroup(capture)],
    });
  }
}
