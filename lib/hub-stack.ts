import * as cdk from 'aws-cdk-lib/core';
import { Construct } from 'constructs';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as logs from 'aws-cdk-lib/aws-logs';
import { HUB_BUS_NAME } from './config';

/**
 * Hub region (ap-south-1): the central event bus every spoke forwards to.
 * Day 1 also adds a log group that captures every event so the spoke
 * forwarding can be tested before the remediator exists.
 */
export class HubStack extends cdk.Stack {
  public readonly bus: events.EventBus;

  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    this.bus = new events.EventBus(this, 'HubBus', { eventBusName: HUB_BUS_NAME });

    const capture = new logs.LogGroup(this, 'EventCapture', {
      logGroupName: '/cloudwatch/hub-event-capture',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    new events.Rule(this, 'CaptureAll', {
      eventBus: this.bus,
      description: 'CloudWatch: capture every forwarded spoke event (test and audit aid)',
      eventPattern: { account: [this.account] },
      targets: [new targets.CloudWatchLogGroup(capture)],
    });
  }
}
