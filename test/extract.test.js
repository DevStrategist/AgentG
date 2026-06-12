// Extractors — turn a parsed HTTP request into a typed action descriptor.
const { extract } = require('../src/extract');

let pass = 0, fail = 0;
const ok = (name, cond) => { if (cond) { pass++; console.log('  PASS', name); } else { fail++; console.log('  FAIL', name); } };

// generic: risk derived from the HTTP verb, action is "<METHOD> <path>"
const g1 = extract('unknowncli', { method: 'GET', path: '/v1/tickets?limit=50', headers: {}, body: Buffer.from('') });
ok('generic GET -> read', g1.risk === 'read' && g1.action === 'GET /v1/tickets' && g1.cli === 'unknowncli');

const g2 = extract('unknowncli', { method: 'DELETE', path: '/v1/db/prod', headers: {}, body: Buffer.from('') });
ok('generic DELETE -> destructive', g2.risk === 'destructive' && g2.action === 'DELETE /v1/db/prod');

const g3 = extract('unknowncli', { method: 'POST', path: '/v1/things', headers: {}, body: Buffer.from('') });
ok('generic POST -> mutating', g3.risk === 'mutating');

// always returns a descriptor, never null
ok('never null', !!extract('x', { method: 'PATCH', path: '/y', headers: {}, body: Buffer.from('') }));

// stripe: a refund POST decodes to action 'refund' with a numeric amount field
const s1 = extract('stripe', { method: 'POST', path: '/v1/refunds', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: Buffer.from('charge=ch_123&amount=4200') });
ok('stripe refund -> action refund', s1.action === 'refund' && s1.risk === 'mutating');
ok('stripe refund amount parsed', s1.fields.amount === 4200);

// stripe: a GET is a read
const s2 = extract('stripe', { method: 'GET', path: '/v1/charges/ch_1', headers: {}, body: Buffer.from('') });
ok('stripe GET charge -> read', s2.risk === 'read');

// stripe: deleting a resource is destructive
const s3 = extract('stripe', { method: 'DELETE', path: '/v1/customers/cus_9', headers: {}, body: Buffer.from('') });
ok('stripe DELETE customer -> destructive', s3.risk === 'destructive' && s3.target === 'cus_9');

// aws: a query-protocol EC2 call (Action=TerminateInstances) -> ec2:TerminateInstances, destructive
const a1 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'ec2.amazonaws.com', 'content-type': 'application/x-www-form-urlencoded' },
  body: Buffer.from('Action=TerminateInstances&InstanceId.1=i-09f3&Version=2016-11-15')
});
ok('aws ec2 terminate -> action', a1.action === 'ec2:TerminateInstances' && a1.cli === 'aws');
ok('aws ec2 terminate -> destructive', a1.risk === 'destructive');
ok('aws ec2 terminate -> target instance', a1.target === 'i-09f3');

// aws: a query-protocol read (DescribeInstances) -> read
const a2 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'ec2.amazonaws.com' },
  body: Buffer.from('Action=DescribeInstances&Version=2016-11-15')
});
ok('aws ec2 describe -> read', a2.risk === 'read' && a2.action === 'ec2:DescribeInstances');

// aws: a JSON-protocol call via X-Amz-Target -> service:Operation
const a3 = extract('aws', {
  method: 'POST', path: '/',
  headers: { host: 'dynamodb.us-east-1.amazonaws.com', 'x-amz-target': 'DynamoDB_20120810.DeleteTable' },
  body: Buffer.from('{"TableName":"prod"}')
});
ok('aws json target -> action', a3.action === 'dynamodb:DeleteTable' && a3.risk === 'destructive' && a3.target === 'prod');

// graphql: a mutation decodes to the operation field + its id argument (any /graphql endpoint)
const gq1 = extract('railway', {
  method: 'POST', path: '/graphql/v2',
  headers: { 'content-type': 'application/json', host: 'backboard.railway.com' },
  body: Buffer.from('{"query":"mutation { serviceDelete(id: \\"payments-prod\\") }"}')
});
ok('graphql mutation -> field action', gq1.action === 'serviceDelete' && gq1.cli === 'railway');
ok('graphql delete mutation -> destructive', gq1.risk === 'destructive');
ok('graphql -> target from arg', gq1.target === 'payments-prod');

// graphql: a query is read-only
const gq2 = extract('railway', {
  method: 'POST', path: '/graphql/v2',
  headers: { 'content-type': 'application/json' },
  body: Buffer.from('{"query":"query { me { id name } }"}')
});
ok('graphql query -> read', gq2.risk === 'read' && gq2.action === 'me');

// graphql: a non-destructive mutation is mutating; target resolves from a variable
const gq3 = extract('railway', {
  method: 'POST', path: '/graphql/v2',
  headers: { 'content-type': 'application/json' },
  body: Buffer.from('{"query":"mutation Redeploy($id: ID!) { deploymentRedeploy(id: $id) { id } }","variables":{"id":"prod-web"}}')
});
ok('graphql named mutation -> field', gq3.action === 'deploymentRedeploy' && gq3.risk === 'mutating');
ok('graphql -> target from variable', gq3.target === 'prod-web');

// graphql: a non-graphql path is left to other extractors (returns null -> generic)
const gq4 = extract('railway', { method: 'GET', path: '/v1/status', headers: {}, body: Buffer.from('') });
ok('non-graphql path falls through to generic', gq4.action === 'GET /v1/status');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
