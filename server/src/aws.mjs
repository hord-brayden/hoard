// Lambda entry point: wires handler.mjs to DynamoDB and S3 using the AWS SDK built into the Node.js runtime
// (no packages are bundled). Every DynamoDB call uses expression placeholders: no request data ever becomes
// part of an expression string.
import { DynamoDBClient, GetItemCommand, UpdateItemCommand, TransactWriteItemsCommand, DeleteItemCommand, PutItemCommand } from "@aws-sdk/client-dynamodb";
import { S3Client, PutObjectCommand, GetObjectCommand, ListObjectVersionsCommand } from "@aws-sdk/client-s3";
import { makeHandler } from "./handler.mjs";

const TABLE = process.env.TABLE;
const BUCKET = process.env.BUCKET;
const ddb = new DynamoDBClient({});
const s3 = new S3Client({});

const S = (v) => ({ S: String(v) });
const N = (v) => ({ N: String(v) });
function unmarshal(item) {
  if (!item) return null;
  const out = {};
  for (const [k, v] of Object.entries(item)) out[k] = "N" in v ? Number(v.N) : v.S;
  return out;
}
const conditionFailed = (e) => e?.name === "ConditionalCheckFailedException" || e?.name === "TransactionCanceledException";

const db = {
  async get(pk) {
    const r = await ddb.send(new GetItemCommand({ TableName: TABLE, Key: { pk: S(pk) }, ConsistentRead: true }));
    return unmarshal(r.Item);
  },
  async redeem(invitePk, slot, nowSec) {
    const invite = await db.get(invitePk);
    if (!invite || !(invite.expires > nowSec)) return null;
    try {
      await ddb.send(new TransactWriteItemsCommand({ TransactItems: [
        { Delete: { TableName: TABLE, Key: { pk: S(invitePk) },
          ConditionExpression: "attribute_exists(pk) AND expires > :now", ExpressionAttributeValues: { ":now": N(nowSec) } } },
        { Put: { TableName: TABLE, ConditionExpression: "attribute_not_exists(pk)", Item: {
          pk: S(slot.pk), tokenHash: S(slot.tokenHash), created: N(slot.created), rev: N(slot.rev), label: S(invite.label || "") } } },
      ] }));
    } catch (e) { if (conditionFailed(e)) return null; throw e; }
    return invite;
  },
  async putRecovery(slot, rec) {
    await ddb.send(new PutItemCommand({ TableName: TABLE, Item: { pk: S(rec.pk), slot: S(rec.slot), tokenHash: S(rec.tokenHash) } }));
    if (slot.recId && slot.recId !== rec.pk) await ddb.send(new DeleteItemCommand({ TableName: TABLE, Key: { pk: S(slot.recId) } }));
    await ddb.send(new UpdateItemCommand({ TableName: TABLE, Key: { pk: S(slot.pk) },
      UpdateExpression: "SET recId = :r", ConditionExpression: "attribute_exists(pk)", ExpressionAttributeValues: { ":r": S(rec.pk) } }));
  },
  async setRev(pk, rev, nowSec) {
    try {
      await ddb.send(new UpdateItemCommand({ TableName: TABLE, Key: { pk: S(pk) },
        UpdateExpression: "SET rev = :rev, lastPut = :now",
        ConditionExpression: "attribute_exists(pk) AND rev <= :rev",
        ExpressionAttributeValues: { ":rev": N(rev), ":now": N(nowSec) } }));
      return true;
    } catch (e) { if (conditionFailed(e)) return false; throw e; }
  },
  async bump(pk, limit, ttl) {
    try {
      await ddb.send(new UpdateItemCommand({ TableName: TABLE, Key: { pk: S(pk) },
        UpdateExpression: "ADD n :one SET #ttl = :ttl",
        ConditionExpression: "attribute_not_exists(n) OR n < :limit",
        ExpressionAttributeNames: { "#ttl": "ttl" },
        ExpressionAttributeValues: { ":one": N(1), ":ttl": N(ttl), ":limit": N(limit) } }));
      return true;
    } catch (e) { if (conditionFailed(e)) return false; throw e; }
  },
};

const blob = {
  async put(key, text) {
    // Object Lock buckets require a checksum on every write.
    const r = await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: text, ContentType: "application/json", ChecksumAlgorithm: "SHA256" }));
    return r.VersionId;
  },
  async get(key, versionId) {
    try {
      const r = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key, ...(versionId ? { VersionId: versionId } : {}) }));
      return { text: await r.Body.transformToString("utf8"), versionId: r.VersionId };
    } catch (e) {
      if (e?.name === "NoSuchKey" || e?.name === "NoSuchVersion" || e?.$metadata?.httpStatusCode === 404 || e?.$metadata?.httpStatusCode === 400) return null;
      throw e;
    }
  },
  async versions(key, max) {
    const r = await s3.send(new ListObjectVersionsCommand({ Bucket: BUCKET, Prefix: key, MaxKeys: max }));
    return (r.Versions || []).filter((v) => v.Key === key)
      .map((v) => ({ id: v.VersionId, at: v.LastModified?.toISOString(), size: v.Size, latest: !!v.IsLatest }));
  },
};

export const handler = makeHandler({ db, blob, log: (o) => console.log(JSON.stringify(o)) });
