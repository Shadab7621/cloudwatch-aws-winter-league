// Shared constants for the CloudWatch governance engine.
export const ACCOUNT = '919006483539';
export const HUB_REGION = 'ap-south-1';
export const SPOKE_REGIONS = ['us-east-1', 'eu-west-1'];
export const HUB_BUS_NAME = 'cloudwatch-hub-bus';
export const hubBusArn = `arn:aws:events:${HUB_REGION}:${ACCOUNT}:event-bus/${HUB_BUS_NAME}`;
