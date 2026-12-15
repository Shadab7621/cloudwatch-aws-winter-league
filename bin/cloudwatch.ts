#!/usr/bin/env node
import * as fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import * as cdk from 'aws-cdk-lib/core';
import { HubStack } from '../lib/hub-stack';
import { SpokeStack } from '../lib/spoke-stack';
import { ApiStack } from '../lib/api-stack';
import { WebStack } from '../lib/web-stack';
import { ACCOUNT, HUB_REGION, SPOKE_REGIONS } from '../lib/config';

const app = new cdk.App();

// Kept in a gitignored file so it never reaches the repository.
const tokenFile = '.origin-token';
if (!fs.existsSync(tokenFile)) fs.writeFileSync(tokenFile, randomBytes(24).toString('hex'));
const originToken = fs.readFileSync(tokenFile, 'utf8').trim();

const hub = new HubStack(app, 'CloudWatchHub', { env: { account: ACCOUNT, region: HUB_REGION } });

for (const region of SPOKE_REGIONS) {
  const spoke = new SpokeStack(app, `CloudWatchSpoke-${region}`, { env: { account: ACCOUNT, region } });
  spoke.addDependency(hub); // the hub bus must exist before spokes forward to it
}

const api = new ApiStack(app, 'CloudWatchApi', { env: { account: ACCOUNT, region: HUB_REGION }, auditTable: hub.auditTable, dlq: hub.dlq, originToken });

new WebStack(app, 'CloudWatchWeb', { env: { account: ACCOUNT, region: HUB_REGION }, apiUrl: api.apiUrl, originToken });

cdk.Tags.of(app).add('project', 'cloudwatch');
