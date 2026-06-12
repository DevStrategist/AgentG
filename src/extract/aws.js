// AWS extractor — decode AWS API calls into "service:Operation" actions. AWS uses two wire styles:
//   - JSON protocol: the operation is in the `X-Amz-Target` header ("Service_Date.Operation").
//   - query protocol (EC2/STS/etc.): the operation is the `Action=` form field in the body.
// The service is taken from the X-Amz-Target prefix or the host (`<service>.<region>.amazonaws.com`).
// Risk is inferred from the operation verb (Describe/Get/List -> read; Delete/Terminate -> destructive).

const READ_PREFIX = /^(Describe|Get|List|Lookup|Query|Scan|BatchGet)/;
const DESTRUCTIVE_PREFIX = /^(Delete|Terminate|Remove|Destroy|Purge|Stop|Disable|Revoke)/;

function riskForOp(op) {
  if (READ_PREFIX.test(op)) return 'read';
  if (DESTRUCTIVE_PREFIX.test(op)) return 'destructive';
  return 'mutating';
}

function serviceFromHost(host) {
  const h = String(host || '').split(':')[0];
  const m = h.match(/^([a-z0-9-]+)\./);
  return m ? m[1] : 'aws';
}

function parseForm(body) {
  const out = {};
  const text = Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '');
  for (const pair of text.split('&')) {
    const i = pair.indexOf('=');
    if (i === -1) continue;
    out[decodeURIComponent(pair.slice(0, i))] = decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
  }
  return out;
}

function firstJsonStringValue(body, keys) {
  let obj = null;
  try { obj = JSON.parse(Buffer.isBuffer(body) ? body.toString('utf8') : String(body || '')); } catch (e) { return null; }
  if (!obj || typeof obj !== 'object') return null;
  for (const k of keys) if (typeof obj[k] === 'string') return obj[k];
  return null;
}

function extract(cli, req) {
  const headers = req.headers || {};
  const target = headers['x-amz-target'];

  // JSON protocol: X-Amz-Target = "DynamoDB_20120810.DeleteTable"
  if (target) {
    const dot = String(target).split('.');
    const op = dot[dot.length - 1] || 'Unknown';
    const svcRaw = (dot[0] || '').split('_')[0] || serviceFromHost(headers.host);
    const service = svcRaw.toLowerCase();
    const tgt = firstJsonStringValue(req.body, ['TableName', 'Name', 'BucketName', 'FunctionName', 'QueueUrl']);
    return { cli, action: `${service}:${op}`, target: tgt, fields: {}, risk: riskForOp(op) };
  }

  // query protocol: Action=TerminateInstances in the form body
  const form = parseForm(req.body);
  if (form.Action) {
    const op = form.Action;
    const service = serviceFromHost(headers.host);
    const tgt = form['InstanceId.1'] || form.InstanceId || form.GroupId || form.BucketName || null;
    return { cli, action: `${service}:${op}`, target: tgt, fields: {}, risk: riskForOp(op) };
  }

  // Unrecognized AWS shape -> let the registry fall back to generic.
  return null;
}

module.exports = { extract, riskForOp };
