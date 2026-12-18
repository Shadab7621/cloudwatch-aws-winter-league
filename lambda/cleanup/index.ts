import { S3Client, ListBucketsCommand, DeleteBucketCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeSecurityGroupsCommand, DeleteSecurityGroupCommand } from '@aws-sdk/client-ec2';
import { DynamoDBClient, ListTablesCommand, DescribeTableCommand, DeleteTableCommand } from '@aws-sdk/client-dynamodb';

// Deletes demo resources (created by the demo button) once they are older than MAX_AGE_MINUTES.
// Only resources named cloudwatch-demo-* or tagged project=cloudwatch-demo are ever touched.
const REGIONS = (process.env.REGIONS ?? 'us-east-1,eu-west-1').split(',');
const MAX_AGE_MS = Number(process.env.MAX_AGE_MINUTES ?? '30') * 60_000;
const PREFIX = 'cloudwatch-demo-';

export const handler = async () => {
  const now = Date.now();
  const result = { buckets: 0, securityGroups: 0, tables: 0, errors: 0 };

  for (const region of REGIONS) {
    const s3 = new S3Client({ region });
    const ec2 = new EC2Client({ region });
    const ddb = new DynamoDBClient({ region });

    const buckets = await s3.send(new ListBucketsCommand({ BucketRegion: region, Prefix: PREFIX }));
    for (const b of buckets.Buckets ?? []) {
      if (!b.Name?.startsWith(PREFIX) || !b.CreationDate || now - b.CreationDate.getTime() < MAX_AGE_MS) continue;
      try { await s3.send(new DeleteBucketCommand({ Bucket: b.Name })); result.buckets++; }
      catch (e: any) { result.errors++; console.error(JSON.stringify({ msg: 'bucket delete failed', bucket: b.Name, error: String(e?.name), detail: String(e?.message) })); }
    }

    const sgs = await ec2.send(new DescribeSecurityGroupsCommand({ Filters: [{ Name: 'tag:project', Values: ['cloudwatch-demo'] }] }));
    for (const sg of sgs.SecurityGroups ?? []) {
      const created = Number(sg.Tags?.find((t) => t.Key === 'createdAtMs')?.Value ?? '0');
      if (!created || now - created < MAX_AGE_MS) continue;
      try { await ec2.send(new DeleteSecurityGroupCommand({ GroupId: sg.GroupId })); result.securityGroups++; }
      catch (e: any) { result.errors++; console.error(JSON.stringify({ msg: 'sg delete failed', sg: sg.GroupId, error: String(e?.name), detail: String(e?.message) })); }
    }

    const listed = await ddb.send(new ListTablesCommand({}));
    for (const name of (listed.TableNames ?? []).filter((n) => n.startsWith(PREFIX))) {
      try {
        const created = (await ddb.send(new DescribeTableCommand({ TableName: name }))).Table?.CreationDateTime;
        if (!created || now - created.getTime() < MAX_AGE_MS) continue;
        await ddb.send(new DeleteTableCommand({ TableName: name })); result.tables++;
      } catch (e: any) { result.errors++; console.error(JSON.stringify({ msg: 'table delete failed', table: name, error: String(e?.name), detail: String(e?.message) })); }
    }
  }
  console.log(JSON.stringify({ msg: 'cleanup done', ...result }));
  return result;
};
