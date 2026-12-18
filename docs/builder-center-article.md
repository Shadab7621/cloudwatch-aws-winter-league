# I built a cloud guard that fixes risky AWS changes in about a minute

*A student build for the AWS Winter League 2026: a multi-region governance engine on AWS Config, EventBridge, Lambda and DynamoDB.*

Live demo: https://dbbgs3aboc0ts.cloudfront.net
Source code: [GitHub link goes here]

## The idea

Most cloud accidents are small. Someone opens SSH to the whole internet "just for a minute", or a bucket loses its public access block. Finding that later in a report is too slow. I wanted something that notices the change, puts it back, and leaves a record of what happened.

I called it CloudWatch. It watches an S3 bucket check and an SSH check in two regions, reverts what it finds from one central region, and shows every step on a live dashboard. You can press a button on the site, create a real but empty and harmless test resource, and watch it get fixed.

## What it does

| Risk | Automatic fix |
| --- | --- |
| An S3 bucket without full Block Public Access | Turns on all four settings |
| A security group open to the internet on SSH (port 22) | Removes only that rule, leaves other rules alone |

If a resource carries the tag `cloudwatch-exempt=true`, it is detected but left alone, and the audit trail records that choice.

## How it is built

![Architecture diagram: two spoke regions send findings to a hub event bus, which triggers the remediator and writes the audit trail]

The design is hub and spoke.

- **Spokes (us-east-1, eu-west-1).** Each has AWS Config recording buckets and security groups, and a small scanner Lambda that runs every minute.
- **Hub (ap-south-1).** An EventBridge bus receives findings from both spokes. A remediator Lambda fixes the resource in the region where it lives, and every step goes into a DynamoDB audit table. A dead-letter queue, CloudWatch alarms and an SNS email make sure a failed fix is never silent.
- **Site.** A static dashboard on S3 behind CloudFront. CloudFront also proxies `/api/*` to an HTTP API that reads the audit trail.

Everything is TypeScript and AWS CDK, in five stacks, with 27 unit tests on the decision logic.

## The part that did not go to plan

My first design relied on AWS Config alone. It worked, but measured end to end it was slow. From the button press to a fixed resource took about 2 minutes 18 seconds at the median. The fix itself took only 3 to 8 seconds. Almost all the time was Config reporting the change.

I then tried the standard fast route: listen to CloudTrail API calls through EventBridge. It never delivered. CloudTrail logged my calls, and a hand-made event sent through the same rule arrived, but no real AWS API event ever reached the default event bus in that region. I did not find the cause, and I would rather say that than guess.

So I added a scanner: a small Lambda in each spoke that looks at the live resources every minute and sends each finding to the same hub bus. Config stayed on as an independent second opinion, and its "compliant" result is what marks a fix as verified.

Measured on the live site:

| Case | Button to fixed | The fix itself | Config's confirmation |
| --- | --- | --- | --- |
| Public S3 bucket (eu-west-1) | 61 s | 3.6 s | 18 s after the fix |
| SSH open to the world (us-east-1) | 53 s | 2.6 s | 134 s after the fix |

These are single runs, not averages. The floor is about a minute because the scanner runs once a minute.

## Other things that bit me

- **Config deadlock in CloudFormation.** The Config recorder will not start without a delivery channel, and the channel will not be created without a recorder. I made the three API calls in the right order with CDK custom resources.
- **Rules that cannot fail.** The S3 default encryption rule can never be made to fail, because a bucket stays encrypted with AES256 even after you delete its encryption setting. The common-ports rule only checks security groups that are attached to something, and my demo group is not. I only kept rules I could really make fail.
- **A rate limit that did not hold.** Behind CloudFront and API Gateway, the last entry of `X-Forwarded-For` is the CloudFront edge, not the visitor, so my per-visitor limit let people through. CloudFront now adds a secret header, and the API only trusts the forwarded address when that header is present.
- **Blocking versus reverting.** On a single account without AWS Organizations I cannot use service control policies, so the engine cannot stop a change. It reverts it, and says so.

## Keeping a public demo button safe

A button that creates real resources needs guardrails. Each visitor gets 8 presses a day and one a minute, with a global daily cap, a total cap, a kill switch, and a cleanup Lambda that deletes test resources after 30 minutes. The site sends a strict Content Security Policy and HSTS and uses no inline script. I also set a budget alert and kept Config recording to just buckets and security groups.

## Cost

The whole project cost about $0.32 from 1 to 18 December (Cost Explorer, before any credits, and the most recent day or so can lag). The biggest line was AWS Config at about $0.26, then S3 at about $0.04 and Cost Explorer itself at $0.01. Lambda, DynamoDB, API Gateway and CloudFront stayed too small to show up. I kept Config cheap by recording only buckets and security groups, and a $5 budget alert watched the account.

## What I would do next

Add more checks (for example an unencrypted volume or a database open to the internet). Each one is a small detection plus a fix function, because the hub, the audit trail and the dashboard are already generic. I would also find out why the CloudTrail route stayed silent, which would bring detection down to seconds.

## Limits

Two checks only, about a minute to detect, one account, two spoke regions. It is a working proof, not a product.

---

*Built with AWS CDK, AWS Config, Amazon EventBridge, AWS Lambda, Amazon DynamoDB, Amazon SQS, Amazon SNS, Amazon CloudWatch alarms, Amazon API Gateway, Amazon S3, Amazon CloudFront and AWS Budgets. This is a student project and is not affiliated with Amazon CloudWatch.*
