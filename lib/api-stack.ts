import * as cdk from 'aws-cdk-lib/core';
import { Construct } from 'constructs';
import * as apigwv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as integrations from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as lambdaNode from 'aws-cdk-lib/aws-lambda-nodejs';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as sqs from 'aws-cdk-lib/aws-sqs';
import * as path from 'node:path';
import { SPOKE_REGIONS } from './config';

export interface ApiStackProps extends cdk.StackProps {
  auditTable: dynamodb.ITable;
  dlq: sqs.IQueue;
  /** Shared secret that CloudFront adds as x-cw-origin; only then is X-Forwarded-For trusted. */
  originToken: string;
}

/** Public read API for the dashboard plus the guarded demo button, and the cleanup job for demo resources. */
export class ApiStack extends cdk.Stack {
  public readonly apiUrl: string;

  constructor(scope: Construct, id: string, props: ApiStackProps) {
    super(scope, id, props);

    const common = {
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      logRetention: logs.RetentionDays.ONE_WEEK,
      bundling: { minify: true, sourceMap: false, target: 'node22' },
    };

    const apiFn = new lambdaNode.NodejsFunction(this, 'ApiFn', {
      ...common,
      entry: path.join(__dirname, '../lambda/api/index.ts'),
      handler: 'handler',
      memorySize: 256,
      timeout: cdk.Duration.seconds(20),
      environment: {
        TABLE_NAME: props.auditTable.tableName,
        DLQ_URL: props.dlq.queueUrl,
        DEMO_TOTAL_LIMIT: '250',
        DEMO_DAILY_LIMIT: '100',
        VISITOR_DAILY_LIMIT: '10',
        COOLDOWN_SECONDS: '10',
        VISITOR_COOLDOWN_SECONDS: '10',
        ORIGIN_TOKEN: props.originToken,
        VISITOR_SALT: cdk.Names.uniqueId(this),
        REGIONS: SPOKE_REGIONS.join(','),
      },
    });
    props.auditTable.grantReadWriteData(apiFn);
    apiFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['sqs:GetQueueAttributes'], resources: [props.dlq.queueArn] }));

    // The demo button may only create things named or tagged cloudwatch-demo.
    apiFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:CreateBucket', 's3:PutBucketTagging', 's3:PutBucketPublicAccessBlock'],
      resources: ['arn:aws:s3:::cloudwatch-demo-*'],
    }));
    apiFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['dynamodb:CreateTable', 'dynamodb:TagResource'],
      resources: [`arn:aws:dynamodb:*:${this.account}:table/cloudwatch-demo-*`],
    }));
    apiFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['ec2:DescribeVpcs', 'ec2:CreateTags'], resources: ['*'] }));
    apiFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['ec2:CreateSecurityGroup'], resources: ['*'] }));
    apiFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ec2:AuthorizeSecurityGroupIngress'],
      resources: ['*'],
      conditions: { StringEquals: { 'aws:ResourceTag/project': 'cloudwatch-demo' } },
    }));

    const api = new apigwv2.HttpApi(this, 'Api', {
      description: 'CloudWatch dashboard API',
      createDefaultStage: false,
      corsPreflight: {
        allowOrigins: ['*'],
        allowMethods: [apigwv2.CorsHttpMethod.GET, apigwv2.CorsHttpMethod.POST, apigwv2.CorsHttpMethod.OPTIONS],
        allowHeaders: ['content-type'],
        maxAge: cdk.Duration.hours(1),
      },
    });
    const integration = new integrations.HttpLambdaIntegration('ApiIntegration', apiFn);
    // Routes live under /api so CloudFront can send /api/* to this API and everything else to the website.
    api.addRoutes({ path: '/api/dashboard', methods: [apigwv2.HttpMethod.GET], integration });
    api.addRoutes({ path: '/api/violations', methods: [apigwv2.HttpMethod.POST], integration });

    // Hard request limits at the edge of the API (the app also enforces a 150-click cap and a cooldown).
    const stage = new apigwv2.HttpStage(this, 'Stage', {
      httpApi: api,
      stageName: '$default',
      autoDeploy: true,
      throttle: { rateLimit: 20, burstLimit: 40 },
    });
    this.apiUrl = stage.url;

    // Cleanup of demo resources every 30 minutes.
    const cleanupFn = new lambdaNode.NodejsFunction(this, 'CleanupFn', {
      ...common,
      entry: path.join(__dirname, '../lambda/cleanup/index.ts'),
      handler: 'handler',
      memorySize: 256,
      timeout: cdk.Duration.minutes(2),
      environment: { REGIONS: SPOKE_REGIONS.join(','), MAX_AGE_MINUTES: '30' },
    });
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['s3:ListAllMyBuckets'], resources: ['*'] }));
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['s3:DeleteBucket'], resources: ['arn:aws:s3:::cloudwatch-demo-*'] }));
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['dynamodb:ListTables'], resources: ['*'] }));
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['dynamodb:DescribeTable', 'dynamodb:DeleteTable'],
      resources: [`arn:aws:dynamodb:*:${this.account}:table/cloudwatch-demo-*`],
    }));
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({ actions: ['ec2:DescribeSecurityGroups'], resources: ['*'] }));
    cleanupFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ec2:DeleteSecurityGroup'],
      resources: ['*'],
      conditions: { StringEquals: { 'aws:ResourceTag/project': 'cloudwatch-demo' } },
    }));
    new events.Rule(this, 'CleanupSchedule', {
      description: 'CloudWatch: delete old demo resources',
      schedule: events.Schedule.rate(cdk.Duration.minutes(30)),
      targets: [new targets.LambdaFunction(cleanupFn)],
    });

    new cdk.CfnOutput(this, 'ApiUrl', { value: stage.url! });
  }
}
