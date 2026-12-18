# CloudWatch: a multi-region AWS governance engine

CloudWatch finds risky changes in an AWS account, reverts them automatically, and keeps an audit trail of every step. It was built for the AWS Winter League 2026.

Live demo: https://dbbgs3aboc0ts.cloudfront.net (press "Trigger a live violation" on the dashboard and watch it get detected and fixed).

This is a student project and is not affiliated with Amazon CloudWatch. The name is just the name we gave it.

## What it does

It watches two kinds of risk in two spoke regions (us-east-1 and eu-west-1):

| Risk | Automatic fix |
| --- | --- |
| An S3 bucket that is not fully protected by Block Public Access | Turns on all four Block Public Access settings |
| A security group that lets the whole internet reach SSH (port 22) | Revokes only that rule and leaves every other rule alone |

A resource tagged `cloudwatch-exempt=true` is detected but deliberately left alone, and the audit trail says so.

Measured on the live site (15 Dec 2026), button press to fixed:

| Case | Button to fixed | The fix itself | AWS Config's own confirmation |
| --- | --- | --- | --- |
| Public S3 bucket, eu-west-1 | 61 s | 3.6 s | 18 s after the fix |
| SSH open to the world, us-east-1 | 53 s | 2.6 s | 134 s after the fix |

These are single runs, not an average. Before the scanner existed, the same path took about 2 minutes 18 seconds at the median, because AWS Config reports changes one to three minutes late.

## How it works

```
 spoke region (us-east-1, eu-west-1)               hub region (ap-south-1)
 +---------------------------------+     +-------------------------------------------+
 | S3 buckets, security groups     |     |  event bus --> remediator Lambda          |
 |   |                             |     |                  |   reverts the change   |
 |   +-- scanner Lambda (1 min) ---+---->|                  |   in the spoke region  |
 |   +-- AWS Config rules ---------+---->|                  v                        |
 +---------------------------------+     |            DynamoDB audit trail           |
                                         |                  |                        |
                                         |            HTTP API --> CloudFront site   |
                                         +-------------------------------------------+
```

1. A scanner Lambda in each spoke checks every bucket and security group once a minute and sends each finding to the hub's event bus.
2. AWS Config records the same resources and rules in each spoke. It is slower, but it is an independent check, and its "compliant" result is what marks a fix as verified.
3. The remediator Lambda in the hub receives each finding, fixes the resource in the region where it lives, and writes the result to DynamoDB.
4. A small HTTP API reads the audit trail. The dashboard is a static site on S3 behind CloudFront, and CloudFront also proxies `/api/*` to the API.

Everything is TypeScript and AWS CDK, in five stacks: hub, two spokes, API and web.

## What is in the audit trail

Every violation produces rows like `DETECTED`, `FIXED`, `SKIPPED` (exempt), `FAILED` or `VERIFIED`, with timings and, for fixes, the before and after state (for example `tcp 22 from 0.0.0.0/0` becoming `Rule revoked`). Each row says whether the scanner or AWS Config spotted it.

## Safety limits on the public demo button

The button creates a real, empty, harmless test resource, so it is limited:

- 60 seconds and 8 presses a day per visitor, 10 seconds between any two presses, 40 a day and 250 in total.
- Test resources are deleted by a cleanup Lambda after 30 minutes.
- A kill switch can turn the button off without a deploy.
- Alarms email the owner if the dead-letter queue is not empty or the remediator throws an error.
- The site sends a strict Content Security Policy, HSTS and other security headers, and uses no inline script or style.

## Run it yourself

You need Node 22 or later, the AWS CLI signed in, and an AWS account bootstrapped for CDK in three regions. Edit the account id and regions in `lib/config.ts` first.

```bash
npm install
npm test                 # 27 unit tests
npx tsc --noEmit         # type check
npx cdk deploy CloudWatchHub -c alertEmail=you@example.com
npx cdk deploy CloudWatchSpoke-us-east-1 CloudWatchSpoke-eu-west-1
npx cdk deploy CloudWatchApi CloudWatchWeb
```

The alert email is passed at deploy time so it is never stored in the repo. Deploy the hub with `-c alertEmail=...` every time, or the alarm subscription is removed. A secret header value that ties the API to CloudFront is generated into a local `.origin-token` file on the first deploy and is not committed.

To remove everything: `npx cdk destroy --all`, then delete the CDK bootstrap stacks.

## What we learned

- **AWS Config recorder and delivery channel deadlock in CloudFormation.** The recorder will not start without a channel, and the channel will not be created without a recorder. The spoke stacks make the three Config API calls in the right order with custom resources instead.
- **A CloudTrail-to-EventBridge route never delivered.** CloudTrail logged our API calls, and a hand-made event went through the same rule, but no real AWS API event ever reached the default event bus. We did not find the cause, so we added the one-minute scanner.
- **Config is too slow to lead.** Detection by Config alone took one to three minutes. The scanner brought button-to-fixed down to about a minute.
- **Some Config rules cannot fail for a demo.** The S3 encryption rule cannot be made to fail because buckets stay encrypted with AES256, and the common-ports rule only checks security groups that are in use. We only kept rules that can really fail.
- **Behind CloudFront and API Gateway, `X-Forwarded-For` is not what it looks like.** Its last entry is the CloudFront edge, so a per-visitor limit keyed on it did not work. CloudFront now adds a secret header, and only requests carrying it are trusted to read the second-to-last entry.
- **Blocking is detect, then revert.** On a single account without AWS Organizations there are no service control policies, so the engine cannot stop a change. It reverts it within seconds of noticing.

## Repository layout

```
bin/            CDK app entry
lib/            hub, spoke, API and web stacks
lambda/         remediator, scanner, API and cleanup functions
web/            the static site (overview, dashboard, scripts, fonts)
test/           unit tests for the remediator, scanner and API logic
design/         the architecture diagram page
```

## Limits, stated plainly

- Two checks only: public S3 buckets and world-open SSH.
- Detection takes up to about a minute because the scanner runs once a minute.
- One account, one hub and two spokes. It reverts changes; it cannot prevent them.
- Costs were kept low by design (Config records only buckets and security groups, and the Lambdas are small), but we have not published a final bill.
