/* One-shot caller for a dedicated n8n lab worker; never automatically retry. */
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');

function secret(name) {
  const text = fs.readFileSync(process.env[name], 'utf8').trim();
  if (!text || /[\r\n]/.test(text)) throw Error('invalid secret');
  return text;
}
function origin(name) {
  const url = new URL(process.env[name]);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
    throw Error('HTTPS origin required');
  return url.origin;
}
function post(url, body, headers, options) {
  return new Promise((resolve, reject) => {
    const request = https.request(url, {method:'POST', ...options, headers:{'Content-Type':'application/json', ...headers}}, response => {
      const chunks=[]; let size=0;
      response.on('data', chunk => { size+=chunk.length; if (size>65536) request.destroy(); else chunks.push(chunk); });
      response.on('end', () => { try {resolve([response.statusCode, JSON.parse(Buffer.concat(chunks))]);} catch (e) {reject(e);} });
      response.on('error', reject);
    });
    request.setTimeout(8000, () => request.destroy(Error('timeout')));
    request.on('error', reject); request.end(body);
  });
}
async function run(input) {
  if (!input || Object.keys(input).sort().join(',') !== 'issue_iid,project_id,run_id') throw Error('input');
  const project=String(input.project_id), issue=String(input.issue_iid), run=String(input.run_id);
  if (![project,issue].every(x=>/^[1-9][0-9]{0,9}$/.test(x) && Number(x)<=2147483647) ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(run)) throw Error('identity');
  const registry=origin('REGISTRY_ORIGIN'), gateway=origin('ARCHON_GATEWAY_ORIGIN');
  const key=secret('REGISTRY_CLAIM_SECRET_FILE'), token=secret('ARCHON_GATEWAY_TOKEN_FILE');
  const regTls={ca:fs.readFileSync(process.env.REGISTRY_CA_FILE)};
  const gwTls={ca:fs.readFileSync(process.env.ARCHON_GATEWAY_CA_FILE),cert:fs.readFileSync(process.env.ARCHON_GATEWAY_CLIENT_CERT_FILE),key:fs.readFileSync(process.env.ARCHON_GATEWAY_CLIENT_KEY_FILE)};
  const sign=(path,data)=>{const body=JSON.stringify(data),ts=String(Math.floor(Date.now()/1000));
    const signature=crypto.createHmac('sha256',key).update(ts+'.'+body).digest('hex');
    return post(registry+path,body,{'X-Timestamp':ts,'X-Signature':signature},regTls);};
  let claim; let out={run_id:run,action:'unknown',reason:'claim_uncertain'};
  try {
    const [status,result]=await sign('/v1/integrations/issue-dispatch-claim',{project_id:project,issue_iid:issue,delivery_id:run});
    if (status!==200 || !['start','hold','unknown'].includes(result.action)) return out;
    if (result.action!=='start') return {...out,action:result.action,reason:result.reason || ''};
    claim=result.claim_id;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(claim)) return out;
  } catch (_) {return out;}
  out={run_id:run,claim_id:claim,action:'unknown',reason:'authorization_uncertain'};
  try {
    const [status,result]=await sign('/v1/integrations/issue-dispatch-authorize',{claim_id:claim,delivery_id:run});
    if (status!==200 || !['start','hold','unknown'].includes(result.action)) return out;
    if (result.action!=='start') return {...out,action:result.action,reason:result.reason || ''};
  } catch (_) {return out;}
  out.reason='gateway_start_uncertain';
  try {
    const [status,result]=await post(gateway+'/v1/integrations/archon-start',JSON.stringify({claim_id:claim,run_id:run}),{'Authorization':'Bearer '+token},gwTls);
    if (status===202 && result.status==='submitted' && result.run_id===run) return {...out,action:'submitted',reason:''};
  } catch (_) {}
  return out;
}
if (require.main===module) {
  const chunks=[];let size=0;
  process.stdin.on('data',x=>{size+=x.length;if(size<=4096) chunks.push(x);});
  process.stdin.on('end',async()=>{try {if(size>4096) throw Error();console.log(JSON.stringify(await run(JSON.parse(Buffer.concat(chunks)))));} catch (_) {console.log(JSON.stringify({action:'unknown',reason:'invalid_input_or_configuration'}));}});
}
module.exports = {run};
