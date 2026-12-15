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
    const dlq = new sqs.Queue(this, 'RemediatorDlq', {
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
      actions: ['s3:PutBucketPublicAccessBlock', 's3:PutEncryptionConfiguration', 's3:GetBucketTagging'],
      resources: ['arn:aws:s3:::*'],
    }));
    this.remediator.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ec2:DescribeSecurityGroups', 'ec2:RevokeSecurityGroupIngress'],
      resources: ['*'],
    }));

    new events.Rule(this, 'RemediateOnCompliance', {
      eventBus: this.bus,
      description: 'CloudWatch: send Config compliance changes to the remediator',
      eventPattern: { source: ['aws.config'], detailType: ['Config Rules Compliance Change'] },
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
