# I built a cloud guard that finds and fixes risky AWS changes in about 15 seconds

*A student build for the AWS Winter League 2026: a multi-region governance engine on AWS Config, EventBridge, Lambda and DynamoDB.*

Live demo: https://dbbgs3aboc0ts.cloudfront.net
Source code: https://github.com/Shadab7621/cloudwatch-aws-winter-league

## The idea

Most cloud accidents are small. Someone opens SSH to the whole internet "just for a minute", a database port is left open, or a bucket loses its public access block. Finding that later in a report is too slow. I wanted something that notices the change, puts it back, and leaves a record of what happened.

I called it CloudWatch. It runs four checks in two regions, reverts what it finds from one central region, and shows every step on a live dashboard. You can press a button on the site, create a real but empty and harmless test resource, and watch it get detected, fixed and checked again.

## What it does

| Risk | Automatic fix |
| --- | --- |
| An S3 bucket without full Block Public Access | Turns on all four settings |
| A security group open to the internet on SSH (port 22) | Removes only that rule, leaves other rules alone |
| A security group open to the internet on RDP, MySQL, PostgreSQL, SQL Server, MongoDB or Redis | Removes only the world-open piece |
| A DynamoDB table with point-in-time recovery off | Turns point-in-time recovery on |

If a resource carries the tag `cloudwatch-exempt=true`, it is detected but left alone, and the audit trail records that choice.

The dashboard also shows a last-scan line ("Scanning every 15 s, last scan 17 s ago, 5 buckets, 5 security groups and 2 tables checked"), a plain-English sentence on every audit row, and CSV and JSON downloads of the audit trail.

## How it is built

![Architecture diagram: two spoke regions send findings to a hub event bus, which triggers the remediator and writes the audit trail]

The design is hub and spoke.

- **Spokes (us-east-1, eu-west-1).** Each has AWS Config recording buckets and security groups, and a scanner Lambda. An EventBridge rule starts the scanner every minute, and each run makes four passes, 15 seconds apart.
- **Hub (ap-south-1).** An EventBridge bus receives findings from both spokes. A remediator Lambda fixes the resource in the region where it lives, and every step goes into a DynamoDB audit table. A dead-letter queue, CloudWatch alarms and an SNS email make sure a failed fix is never silent.
- **Site.** A static dashboard on S3 behind CloudFront. CloudFront also proxies `/api/*` to an HTTP API that reads the audit trail.

Everything is TypeScript and AWS CDK, in five stacks, with 42 unit tests on the decision logic.

## The part that did not go to plan

My first design relied on AWS Config alone. It worked, but measured end to end it was slow. From the button press to a fixed resource took about 2 minutes 18 seconds at the median. The fix itself took only a few seconds. Almost all the time was Config reporting the change.

I then tried the standard fast route: listen to CloudTrail API calls through EventBridge. It never delivered. CloudTrail logged my calls, and a hand-made event sent through the same rule arrived, but no real AWS API event ever reached the default event bus in that region. I did not find the cause, and I would rather say that than guess.

So I added a scanner: a small Lambda in each spoke that looks at the live resources and sends each finding to the same hub bus. At first it ran once a minute, which brought the whole path down to about a minute. Running four passes a minute, 15 seconds apart, brought it down to 12 to 19 seconds. AWS Config stayed on as an independent second opinion for the S3 and SSH checks.

Measured on the live site on 18 December, one run per case:

| Case | Button to fixed | The fix itself | How it was verified |
| --- | --- | --- | --- |
| Public S3 bucket (eu-west-1) | 11.6 s | 1.5 s | AWS Config, 54.6 s after the fix |
| SSH open to the world (us-east-1) | 16.1 s | 3.4 s | AWS Config, about 59 s after the fix |
| RDP port open to the world (eu-west-1) | 19.3 s | 1.6 s | Re-read of the group, 0.76 s after the fix |
| DynamoDB table without backups (us-east-1) | 13.4 s | 2.6 s | Re-read of the table, 0.71 s after the fix |

These are single runs, not averages. Before the 15-second scanner the same S3 and SSH paths took 61 s and 53 s.

The risky-port and DynamoDB checks have no AWS Config rule in this project, so the remediator re-reads the resource after the fix and records that as the verification. The audit row says `recheck`, so it is clear this confirmation comes from my own code and not from an independent service.

## Other things that bit me

- **Config deadlock in CloudFormation.** The Config recorder will not start without a delivery channel, and the channel will not be created without a recorder. I made the three API calls in the right order with CDK custom resources.
- **Rules that cannot fail.** The S3 default encryption rule can never be made to fail, because a bucket stays encrypted with AES256 even after you delete its encryption setting. The common-ports rule only checks security groups that are attached to something, and my demo group is not. I only kept rules I could really make fail.
- **A rate limit that did not hold.** Behind CloudFront and API Gateway, the last entry of `X-Forwarded-For` is the CloudFront edge, not the visitor, so my per-visitor limit let people through. CloudFront now adds a secret header, and the API only trusts the forwarded address when that header is present.
- **Two scans, one problem.** With scans 15 seconds apart, the same resource can be found twice before the first fix lands. The remediator takes a short per-resource lock, and a late Config alert for something already fixed is ignored.
- **Blocking versus reverting.** On a single account without AWS Organizations I cannot use service control policies, so the engine cannot stop a change. It reverts it, and says so.

## Keeping a public demo button safe

A button that creates real resources needs guardrails. Each visitor gets 10 presses a day and one every 10 seconds, with a global daily cap of 100, a total cap of 500, a kill switch, and a cleanup Lambda that deletes test resources after 30 minutes. The site sends a strict Content Security Policy and HSTS and uses no inline script. I also set a budget alert and kept Config recording to just buckets and security groups.

## Cost

The whole project cost about $0.43 from 1 to 19 December (Cost Explorer, before any credits, and the most recent day or so can lag). The biggest line was AWS Config at about $0.30, then S3 at about $0.09 and Cost Explorer itself at $0.02. Lambda came to about $0.0014, even with the scanner waking up four times a minute in two regions, and DynamoDB, API Gateway and CloudFront each stayed under a cent. I kept Config cheap by recording only buckets and security groups, and a $5 budget alert watched the account.

## What I would do next

Add more checks (for example an unencrypted volume). Each one is a small detection plus a fix function, because the hub, the audit trail and the dashboard are already generic. I would also find out why the CloudTrail route stayed silent, and add an independent confirmation for the checks that Config does not cover.

## Limits

Four checks, up to about 15 seconds to detect, one account, two spoke regions. It reverts changes and cannot prevent them. It is a working proof, not a product.

---

*Built with AWS CDK, AWS Config, Amazon EventBridge, AWS Lambda, Amazon DynamoDB, Amazon SQS, Amazon SNS, Amazon CloudWatch alarms, Amazon API Gateway, Amazon S3, Amazon CloudFront and AWS Budgets. This is a student project and is not affiliated with Amazon CloudWatch.*
