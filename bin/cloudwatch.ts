#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib/core';
import { HubStack } from '../lib/hub-stack';
import { SpokeStack } from '../lib/spoke-stack';
import { ApiStack } from '../lib/api-stack';
import { ACCOUNT, HUB_REGION, SPOKE_REGIONS } from '../lib/config';

const app = new cdk.App();

const hub = new HubStack(app, 'CloudWatchHub', { env: { account: ACCOUNT, region: HUB_REGION } });

for (const region of SPOKE_REGIONS) {
  const spoke = new SpokeStack(app, `CloudWatchSpoke-${region}`, { env: { account: ACCOUNT, region } });
  spoke.addDependency(hub); // the hub bus must exist before spokes forward to it
}

new ApiStack(app, 'CloudWatchApi', { env: { account: ACCOUNT, region: HUB_REGION }, auditTable: hub.auditTable, dlq: hub.dlq });

cdk.Tags.of(app).add('project', 'cloudwatch');
