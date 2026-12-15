import * as cdk from 'aws-cdk-lib/core';
import { Construct } from 'constructs';
import * as config from 'aws-cdk-lib/aws-config';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as cr from 'aws-cdk-lib/custom-resources';
import { HUB_BUS_NAME, hubBusArn } from './config';

/**
 * Spoke region: detects risky changes two ways and forwards them to the hub bus.
 *  - Fast path: EventBridge matches CloudTrail management API calls (seconds).
 *  - Config path: AWS Config managed rules record compliance (minutes).
 * Only S3 buckets and security groups are recorded, to keep Config cost low.
 */
export class SpokeStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    // ---- AWS Config: recorder limited to the two resource types we govern ----
    const deliveryBucket = new s3.Bucket(this, 'ConfigBucket', {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      encryption: s3.BucketEncryption.S3_MANAGED,
      enforceSSL: true,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
      lifecycleRules: [{ expiration: cdk.Duration.days(7) }],
    });

    const configRole = new iam.Role(this, 'ConfigRole', {
      assumedBy: new iam.ServicePrincipal('config.amazonaws.com'),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWS_ConfigRole')],
    });
    deliveryBucket.grantReadWrite(configRole);

    // The AWS::Config::ConfigurationRecorder and DeliveryChannel resources deadlock each
    // other in CloudFormation (the recorder will not finish without a channel, the channel
    // will not be created without a recorder; confirmed in CloudTrail on 15 Dec). So we make
    // the three API calls ourselves, in the order Config needs: recorder, channel, start.
    // Deleting runs in reverse: stop, delete channel, delete recorder.
    const RECORDER_NAME = 'default';
    const sdkPolicy = cr.AwsCustomResourcePolicy.fromStatements([
      new iam.PolicyStatement({
        actions: [
          'config:PutConfigurationRecorder', 'config:DeleteConfigurationRecorder',
          'config:PutDeliveryChannel', 'config:DeleteDeliveryChannel',
          'config:StartConfigurationRecorder', 'config:StopConfigurationRecorder',
        ],
        resources: ['*'],
      }),
      new iam.PolicyStatement({ actions: ['iam:PassRole'], resources: [configRole.roleArn] }),
    ]);

    const putRecorder = new cr.AwsCustomResource(this, 'PutRecorder', {
      onCreate: {
        service: 'ConfigService',
        action: 'putConfigurationRecorder',
        parameters: {
          ConfigurationRecorder: {
            name: RECORDER_NAME,
            roleARN: configRole.roleArn,
            recordingGroup: {
              allSupported: false,
              includeGlobalResourceTypes: false,
              resourceTypes: ['AWS::S3::Bucket', 'AWS::EC2::SecurityGroup'],
            },
          },
        },
        physicalResourceId: cr.PhysicalResourceId.of('cloudwatch-recorder'),
      },
      onDelete: {
        service: 'ConfigService',
        action: 'deleteConfigurationRecorder',
        parameters: { ConfigurationRecorderName: RECORDER_NAME },
      },
      policy: sdkPolicy,
    });
    putRecorder.node.addDependency(configRole);

    const putChannel = new cr.AwsCustomResource(this, 'PutChannel', {
      onCreate: {
        service: 'ConfigService',
        action: 'putDeliveryChannel',
        parameters: { DeliveryChannel: { name: 'default', s3BucketName: deliveryBucket.bucketName } },
        physicalResourceId: cr.PhysicalResourceId.of('cloudwatch-channel'),
      },
      onDelete: {
        service: 'ConfigService',
        action: 'deleteDeliveryChannel',
        parameters: { DeliveryChannelName: 'default' },
      },
      policy: sdkPolicy,
    });
    putChannel.node.addDependency(putRecorder, deliveryBucket);

    const startRecorder = new cr.AwsCustomResource(this, 'StartRecorder', {
      onCreate: {
        service: 'ConfigService',
        action: 'startConfigurationRecorder',
        parameters: { ConfigurationRecorderName: RECORDER_NAME },
        physicalResourceId: cr.PhysicalResourceId.of('cloudwatch-recorder-started'),
      },
      onDelete: {
        service: 'ConfigService',
        action: 'stopConfigurationRecorder',
        parameters: { ConfigurationRecorderName: RECORDER_NAME },
      },
      policy: sdkPolicy,
    });
    startRecorder.node.addDependency(putChannel);
    const recorder = startRecorder;

    // ---- Three managed rules ----
    const rules = [
      new config.ManagedRule(this, 'S3NoPublic', {
        identifier: config.ManagedRuleIdentifiers.S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED,
        description: 'CloudWatch: S3 buckets must block public access',
      }),
      new config.ManagedRule(this, 'SshClosed', {
        identifier: config.ManagedRuleIdentifiers.EC2_SECURITY_GROUPS_INCOMING_SSH_DISABLED,
        description: 'CloudWatch: security groups must not allow SSH from anywhere',
      }),
      // Not used, tested 15 Dec: S3 default encryption cannot be switched off any more (the bucket stays
      // AES256), so that rule can never fail; restricted-common-ports only checks security groups that are
      // attached to something, so it never sees an unattached demo group; vpc-sg-port-restriction-check
      // runs on a schedule, too slow for a live demo.
    ];
    rules.forEach((r) => r.node.addDependency(recorder));

    // ---- Forwarding to the hub bus ----
    const forwardRole = new iam.Role(this, 'ForwardRole', {
      assumedBy: new iam.ServicePrincipal('events.amazonaws.com'),
    });
    forwardRole.addToPolicy(new iam.PolicyStatement({ actions: ['events:PutEvents'], resources: [hubBusArn] }));
    const hubBus = events.EventBus.fromEventBusArn(this, 'HubBus', hubBusArn);
    const toHub = new targets.EventBus(hubBus, { role: forwardRole });

    // Every compliance change is forwarded (NON_COMPLIANT = violation found,
    // COMPLIANT = fix verified). The hub decides what to remediate.
    // A CloudTrail "fast path" was tried on 15 Dec and never delivered events
    // (see PROGRESS.md), so detection relies on Config, measured at about 90 s to 2.5 min.
    new events.Rule(this, 'ForwardConfig', {
      description: `CloudWatch: forward Config compliance changes to ${HUB_BUS_NAME}`,
      eventPattern: {
        source: ['aws.config'],
        detailType: ['Config Rules Compliance Change'],
      },
      targets: [toHub],
    });

    cdk.Tags.of(this).add('project', 'cloudwatch');
  }
}
