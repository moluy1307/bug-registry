import React, {useState, useRef, useEffect} from 'react';
import {createRoot} from 'react-dom/client';
import '@astryxdesign/core/reset.css';
import '@astryxdesign/core/astryx.css';
import {Layout, LayoutHeader, LayoutContent, LayoutPanel, HStack, VStack} from '@astryxdesign/core/Layout';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Button} from '@astryxdesign/core/Button';
import {ClickableCard} from '@astryxdesign/core/ClickableCard';
import {Selector} from '@astryxdesign/core/Selector';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {Section} from '@astryxdesign/core/Section';
import {Link} from '@astryxdesign/core/Link';
import {TextInput} from '@astryxdesign/core/TextInput';
import {StatusDot} from '@astryxdesign/core/StatusDot';
import {Divider} from '@astryxdesign/core/Divider';
import {Tab, TabList} from '@astryxdesign/core/TabList';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {Theme} from '@astryxdesign/core/theme';
import {AppShell} from '@astryxdesign/core/AppShell';
import {themes, defaultThemeSlug} from './astryx-themes';
import {createDesktopSigner} from './desktop-signer';
import {ocrLabel} from './ocr-label';
import {ciContext} from './ci-context';

type Bug = {id: string; bug_number: number; title?: string | null; occurrences: number; has_open_mr: boolean; states: Record<string,string>};
type Snapshot = {id?: string; bug_id: string; title?: string | null; graylog_url?: string | null; error_excerpt?:string | null; error_excerpt_source?:string | null; occurrences: number; first_seen: string | null; last_seen: string | null;
  updated_at: string | null;
  axes: Record<string,{state: string | null; reason?: string; evidence?: string; source?: string; observed_at?: string; failure_node?: string}>;
  deployments: Array<{environment: string; state: string; stale_since: string | null}>;
  candidates: Array<{id?: string; bug_id: string; reason: string; occurrences?:number; last_seen?:number | null; states?:Record<string,string>}>;
  issues: Array<{gitlab_project_id: string; issue_iid: string; state: string}>;
  ci: {state: string; url?: string; gitlab_project_id?: string; mr_id?: string; pipeline_id?: string} | null;
  ocr?: {state: string; head_sha?: string | null; observed_at?: string | null; stale_since?: string | null; source?: string | null; mr_id?: string | null; gitlab_project_id?: string | null} | null;
  archon_run: {run_id: string; state: string; failure_kind: string | null} | null;
  timeline: Array<{axis: string; state: string; source: string; observed_at: string; outcome: string; reason: string | null}>;
  mr_link_review_required?: boolean;
  dispatch_claim?: {claim_id:string;state:string} | null;
  issue_observations?: Array<{call_id:string;tool_call_id:string;project_id:string;issue_iid:string;received_at:string}>;
  solution_proposal?: {revision:number;solution_sha256:string;state:string;solution:string;reviews?:Array<{decision:string;actor:string;reason:string;occurred_at:number}>} | null;
  solution_review_allowed?: boolean;
  merge_requests: Array<{mr_id: string; state: string; url?: string}>};
type Signer = {getPublicKey(): Promise<string>; signEvent(event: unknown): Promise<unknown>};
declare global { interface Window { nostr?: Signer } }
class IdentityUnavailable extends Error {}

const names: Record<string,string> = {investigation:'Điều tra', reproduction:'Tái hiện', execution:'Xử lý',
  code_change:'Thay đổi mã', deployment:'Triển khai', verification:'Xác minh'};
function time(value: string | null | undefined) {
  if (!value) return 'Chưa có dữ liệu';
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? 'Không xác định' : date.toLocaleString('vi-VN');
}
function safeLink(value?: string | null) {
  if (!value) return null;
  try { const url = new URL(value); return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.href : null; }
  catch { return null; }
}

async function signedRequest(path: string, method: 'GET' | 'POST' = 'GET', data?: unknown) {
  if (window.location.pathname.startsWith('/standalone')) {
    const response = await fetch(path, {method, cache:'no-store', credentials:'same-origin',
      ...(method === 'POST' ? {headers:{'Content-Type':'application/json'},body:JSON.stringify(data)} : {})});
    if (!response.ok) throw new Error(`Không thể tải dữ liệu (HTTP ${response.status}).`);
    return response.json();
  }
  const hostOrigin = new URLSearchParams(window.location.search).get('host_origin');
  const signer: Signer | undefined = window.nostr || (hostOrigin ? createDesktopSigner(window, hostOrigin) : undefined) || undefined;
  if (!signer) throw new Error('Cần kết nối bộ ký Nostr hỗ trợ NIP-07.');
  const url = new URL(path, window.location.origin).href;
  const pubkey = await signer.getPublicKey();
  const encode = (event: unknown) => btoa(unescape(encodeURIComponent(JSON.stringify(event))));
  const headers: Record<string, string> = {};
  const config = await fetch('/bug-registry/v1/gui-auth-config', {cache: 'no-store'});
  if (config.ok) {
    const {relay_origin} = await config.json();
    const relay = new URL(relay_origin);
    if (!['https:', 'http:'].includes(relay.protocol) || relay.username || relay.password || relay.pathname !== '/' || relay.search || relay.hash)
      throw new Error('Cấu hình xác thực Buzz không hợp lệ.');
    const body = JSON.stringify([{kinds:[39008], '#p':[pubkey], '#t':['dm','forum','stream','system','workflow'], membership_snapshot:1}]);
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body))),
      value => value.toString(16).padStart(2, '0')).join('');
    const relayNonce = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      value => value.toString(16).padStart(2, '0')).join('');
    const proof = await signer.signEvent({kind:27235, pubkey, created_at:Math.floor(Date.now()/1000),
      tags:[['u', relay.origin + '/query'], ['method','POST'], ['payload',hash], ['nonce',relayNonce]], content:''});
    headers['X-Buzz-Membership-Proof'] = `Nostr ${encode(proof)}`;
  } else if (config.status !== 404) throw new Error('Không thể tải cấu hình xác thực Buzz.');
  const body = method === 'POST' ? JSON.stringify(data) : undefined;
  const payloadHash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', body === undefined ? new Uint8Array() : new TextEncoder().encode(body))),
    value => value.toString(16).padStart(2, '0')).join('');
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    value => value.toString(16).padStart(2, '0')).join('');
  const event = await signer.signEvent({kind: 27235, pubkey, created_at: Math.floor(Date.now()/1000),
    tags: [['u', url], ['method', method], ['payload', payloadHash], ['nonce', nonce]], content: ''});
  headers.Authorization = `Nostr ${encode(event)}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(url, {method, headers, body, cache:'no-store'});
  if (!response.ok) {
    if (response.status === 503) {
      const body = await response.json().catch(() => null);
      if (['membership_unavailable','verifier_unavailable','verifier_invalid','replay_unavailable'].includes(body?.error))
        throw new IdentityUnavailable('Không thể xác minh quyền truy cập Buzz.');
    }
    throw new Error(`Không thể tải dữ liệu (HTTP ${response.status}).`);
  }
  return response.json();
}
const signedGet = (path:string) => signedRequest(path);

const stateLabels: Record<string,string> = {failed:'Thất bại', done:'Đã hoàn tất', running:'Đang xử lý', queued:'Đang chờ',
  open:'Đang mở', opened:'Đang mở', awaiting_merge:'Chờ merge', merged:'Đã merge', reproduced:'Đã tái hiện',
  root_cause_confirmed:'Đã xác nhận nguyên nhân', investigating:'Đang điều tra', suspected_regression:'Nghi ngờ tái diễn',
  proposed:'Chờ xác minh', verified:'Đã xác minh', rejected:'Đã từ chối',
  start_unknown:'Chưa xác định run đã bắt đầu'};
function label(value?: string | null) { return value ? (stateLabels[value] || value.replaceAll('_', ' ')) : 'Chưa xác nhận'; }
function signal(b: Bug) {
  if (b.states.verification === 'suspected_regression') return {variant:'error' as const, label:'Nghi ngờ tái diễn'};
  if (b.states.execution === 'failed') return {variant:'error' as const, label:'Archon thất bại'};
  if (b.has_open_mr) return {variant:'warning' as const, label:'Có MR đang chờ merge'};
  if (b.states.code_change === 'merged') return {variant:'accent' as const, label:'Đã merge · xem triển khai'};
  if (b.states.execution === 'start_unknown') return {variant:'warning' as const, label:'Chưa xác định run đã bắt đầu'};
  if (['queued','running'].includes(b.states.execution)) return {variant:'accent' as const, label:'Đang xử lý'};
  return {variant:'neutral' as const, label:'Chưa có trạng thái xác nhận'};
}
function App() {
  const standalone = window.location.pathname.startsWith('/standalone');
  const compact = useMediaQuery('(max-width: 48rem)');
  const params = new URLSearchParams(window.location.search);
  const tenant = params.get('tenant') || '', project = params.get('project') || '', channel = params.get('channel') || '', linkedBug = params.get('bug') || '';
  const [bugs,setBugs] = useState<Bug[]>([]); const [selected,setSelected] = useState<Snapshot | null>(null);
  const [selectedId,setSelectedId] = useState(''); const [error,setError] = useState(''); const [loaded,setLoaded] = useState(false);
  const [busy,setBusy] = useState(false); const [query,setQuery] = useState(''); const [filter,setFilter] = useState('all');
  const [releaseReason,setReleaseReason] = useState('');
  const [issueReason,setIssueReason] = useState('');
  const [solutionReason,setSolutionReason] = useState('');
  const [nextBefore,setNextBefore] = useState<number | null>(null);
  const [pageCursors,setPageCursors] = useState<Array<number | null>>([null]);
  const [pageIndex,setPageIndex] = useState(0);
  const [scopeInfo,setScopeInfo] = useState<{project:string;channels:Array<{id:string;name?:string | null;bug_count:number}>} | null>(null);
  const [channelFilter,setChannelFilter] = useState('all');
  const [tab,setTab] = useState('overview'); const [refreshed,setRefreshed] = useState<Date | null>(null); const serial = useRef(0);
  const base = standalone ? '/standalone/api/bugs' : `/bug-registry/v1/tenants/${encodeURIComponent(tenant)}/projects/${encodeURIComponent(project)}/channels/${encodeURIComponent(channel)}/bugs`;
  async function open(id:string) {
    const request = ++serial.current; setError(''); setBusy(true);
    try { const data = await signedGet(`${base}/${encodeURIComponent(id)}/snapshot`); if (request === serial.current) {setSelected(data); setSelectedId(data.id || id); setTab('overview');
      const url=new URL(window.location.href); url.searchParams.set('bug',data.id || id); window.history.replaceState(null,'',url); } }
    catch(e) {if (request === serial.current) {const message = (e as Error).message; setError(message); if (e instanceof IdentityUnavailable || /HTTP (401|404)/.test(message)) {setSelected(null); setSelectedId(''); setBugs([]); setNextBefore(null);}}} finally {if (request === serial.current) setBusy(false);}
  }
  async function load(chosenChannel=channelFilter) {
    const request = ++serial.current; setError(''); setBusy(true);
    try { if (!standalone && (!tenant || !project || !channel)) throw new Error('Liên kết thiếu tenant, project hoặc channel.');
      const suffix=standalone && chosenChannel !== 'all' ? `&channel=${encodeURIComponent(chosenChannel)}` : '';
      const data = await signedGet(`${base}?limit=20${suffix}`); if (request !== serial.current) return;
      setBugs(data.bugs); setNextBefore(data.next_before ?? null); setPageCursors([null]); setPageIndex(0); setLoaded(true); setRefreshed(new Date());
      const id = selectedId || linkedBug;
      if (id) { const detail = await signedGet(`${base}/${encodeURIComponent(id)}/snapshot`); if (request === serial.current) {setSelected(detail); setSelectedId(detail.id || id);} }
    } catch(e) {if (request === serial.current) {const message = (e as Error).message; setError(message); if (e instanceof IdentityUnavailable || /HTTP (401|404)/.test(message)) {setSelected(null); setSelectedId(''); setBugs([]); setNextBefore(null);}}} finally {if (request === serial.current) setBusy(false);}
  }
  useEffect(() => { if (standalone) { void load(); void signedGet('/standalone/api/overview').then(setScopeInfo).catch(() => setScopeInfo(null)); } }, []);
  async function goToPage(index:number, cursor:number | null) {
    const request=++serial.current; setError(''); setBusy(true);
    try {
      const suffix=standalone && channelFilter !== 'all' ? `&channel=${encodeURIComponent(channelFilter)}` : '';
      const data=await signedGet(`${base}?limit=20${cursor === null ? '' : `&before=${cursor}`}${suffix}`);
      if (request===serial.current) {setBugs(data.bugs); setNextBefore(data.next_before ?? null); setPageIndex(index);
        setPageCursors(previous => [...previous.slice(0,index),cursor]); setRefreshed(new Date());}
    } catch(e) {if(request===serial.current) {const message=(e as Error).message; setError(message);
      if (e instanceof IdentityUnavailable || /HTTP (401|404)/.test(message)) {setSelected(null);setSelectedId('');setBugs([]);setNextBefore(null);}}}
    finally {if(request===serial.current) setBusy(false);}
  }
  async function releaseFailedClaim() {
    if (!selected?.dispatch_claim || selected.dispatch_claim.state !== 'failed' || !releaseReason.trim() || !selectedId) return;
    setBusy(true);setError('');
    try {
      await signedRequest(`${base}/${encodeURIComponent(selectedId)}/claims/${encodeURIComponent(selected.dispatch_claim.claim_id)}/release`,'POST',{reason:releaseReason.trim()});
      setReleaseReason('');
      const refreshedDetail=await signedGet(`${base}/${encodeURIComponent(selectedId)}/snapshot`);
      setSelected(refreshedDetail);
    } catch(e) {setError((e as Error).message);} finally {setBusy(false);}
  }
  async function confirmObservation(observation:NonNullable<Snapshot['issue_observations']>[number]) {
    if (!selectedId || !issueReason.trim()) return;
    setBusy(true);setError('');
    try {
      await signedRequest(`${base}/${encodeURIComponent(selectedId)}/observations/confirm`,'POST',
        {call_id:observation.call_id,tool_call_id:observation.tool_call_id,reason:issueReason.trim()});
      setIssueReason('');setSelected(await signedGet(`${base}/${encodeURIComponent(selectedId)}/snapshot`));
    } catch(e) {setError((e as Error).message);} finally {setBusy(false);}
  }
  async function reviewSolution(decision:'verified'|'rejected') {
    const proposal=selected?.solution_proposal;
    if (!proposal || !selectedId || !solutionReason.trim()) return;
    setBusy(true);setError('');
    try {
      await signedRequest(`${base}/${encodeURIComponent(selectedId)}/solution-review`,'POST',
        {revision:proposal.revision,solution_sha256:proposal.solution_sha256,decision,reason:solutionReason.trim()});
      setSolutionReason('');setSelected(await signedGet(`${base}/${encodeURIComponent(selectedId)}/snapshot`));
    } catch(e) {setError((e as Error).message);} finally {setBusy(false);}
  }
  const visible = bugs.filter(b => (`bug-${b.bug_number} ${b.title || ''}`.toLowerCase().includes(query.trim().toLowerCase())) &&
    (filter === 'all' || (filter === 'attention' && (b.states.execution === 'failed' || b.states.verification === 'suspected_regression')) || (filter === 'merge' && b.has_open_mr)));
  const activeBug = bugs.find(b => b.id === selectedId);
  const currentSignal = selected?.mr_link_review_required
    ? {variant:'warning' as const, label:'Cần kiểm tra liên kết MR'}
    : activeBug ? signal(activeBug) : null;
  const timeline = selected && <VStack gap={3}><Heading level={3}>Lịch sử cập nhật</Heading>
    <Text type="supporting" color="secondary">Các thay đổi trạng thái đã được Registry ghi nhận.</Text>
    {selected.timeline.length === 0 && <Text type="body">Chưa có sự kiện trạng thái.</Text>}
    {selected.timeline.map((event, index) => <VStack key={index} gap={1}>
      <HStack gap={2} vAlign="center"><StatusDot variant={event.outcome === 'applied' ? 'accent' : 'neutral'} label={event.outcome}/>
        <Text type="body">{names[event.axis] || event.axis}: {label(event.state)}</Text></HStack>
      <Text type="supporting" color="secondary">{time(event.observed_at)} · {event.source} · {event.outcome}</Text>
      {event.reason && <Text type="body">{event.reason}</Text>}
    </VStack>)}</VStack>;
  const list = <VStack gap={4}><VStack gap={1}><Text type="supporting" color="secondary">DỰ ÁN / {scopeInfo?.project || project || 'CHƯA XÁC ĐỊNH'}</Text><Heading level={2}>Danh sách bug</Heading>
    <Text type="supporting" color="secondary">{loaded ? `Trang ${pageIndex + 1} · ${bugs.length} bug` : standalone ? 'Tải danh sách bug của dự án' : 'Kết nối để xem bug trong channel'}</Text></VStack>
    <Button label={loaded ? 'Làm mới danh sách' : 'Kết nối và tải danh sách'} variant={loaded ? 'secondary' : 'primary'} onClick={load} isLoading={busy}/>
    {error && <Section variant="muted" padding={3}><Text type="body">{error}</Text></Section>}
    {loaded && <>{standalone && scopeInfo && <Selector label="Channel" value={channelFilter} options={[{value:'all',label:'Tất cả channel'}, ...scopeInfo.channels.map(c=>({value:c.id,label:`${c.name || `Channel chưa có tên (${c.id.slice(0,8)}…)`} · ${c.bug_count} bug`}))]} onChange={value=>{setChannelFilter(value);void load(value);}}/>}
      <TextInput label="Tìm theo mã bug" placeholder="Mã bug hoặc nội dung lỗi" value={query} onChange={setQuery} type="search"/>
      <HStack gap={1} wrap="wrap"><Button label="Tất cả" size="sm" aria-pressed={filter === 'all'} variant={filter === 'all' ? 'secondary' : 'ghost'} onClick={() => setFilter('all')}/>
      <Button label="Cần chú ý" size="sm" aria-pressed={filter === 'attention'} variant={filter === 'attention' ? 'secondary' : 'ghost'} onClick={() => setFilter('attention')}/>
      <Button label="Chờ merge" size="sm" aria-pressed={filter === 'merge'} variant={filter === 'merge' ? 'secondary' : 'ghost'} onClick={() => setFilter('merge')}/></HStack><Divider/>
      {visible.length === 0 && <Text type="body">Không có bug phù hợp với bộ lọc.</Text>}
      {visible.map(b => {const s = signal(b); return <ClickableCard key={b.id} label={`Mở BUG-${b.bug_number}: ${b.title || 'Chưa có nội dung lỗi'}`} variant={selectedId === b.id ? 'blue' : 'muted'} padding={3} onClick={() => open(b.id)}><VStack gap={2}>
        <HStack gap={2} vAlign="center" hAlign="between"><Text type="body">BUG-{b.bug_number}</Text>
          <Text type="supporting" color="secondary">{b.occurrences ? `${b.occurrences} lần` : 'Chưa đối soát log'}</Text></HStack>
        <Text type="body">{b.title || 'Chưa có nội dung lỗi'}</Text>
        <HStack gap={2} vAlign="center"><StatusDot variant={s.variant} label={s.label}/><Text type="supporting">{s.label}</Text></HStack>
        {b.has_open_mr && b.states.execution === 'failed' && <Text type="supporting">Có MR đang chờ merge</Text>}
      </VStack></ClickableCard>;})}
      <HStack gap={2} vAlign="center" hAlign="between"><Button label="Trang trước" variant="secondary" onClick={() => goToPage(pageIndex-1,pageCursors[pageIndex-1])} isDisabled={busy || pageIndex === 0}/>
        <Text type="supporting">Trang {pageIndex + 1}</Text><Button label="Trang sau" variant="secondary" onClick={() => nextBefore !== null && goToPage(pageIndex+1,nextBefore)} isDisabled={busy || nextBefore === null}/></HStack>
      <Text type="supporting" color="secondary">Tìm kiếm và lọc áp dụng cho trang hiện tại.</Text></>}
    {refreshed && <Text type="supporting" color="secondary">Danh sách cập nhật lúc {refreshed.toLocaleTimeString('vi-VN')}</Text>}</VStack>;
  const overview = selected && <VStack gap={6}>
    <Section variant="muted" padding={5}><VStack gap={3}><Heading level={3}>Log lỗi</Heading>
      {selected.error_excerpt ? <><Text type="supporting" color="secondary">Trích đoạn đã ẩn thông tin nhạy cảm từ Graylog.</Text><CodeBlock code={selected.error_excerpt} language="plaintext"/></> : <Text type="body">Chưa lưu trích đoạn log cho bug này. Mở Graylog để xem log gốc nếu có liên kết.</Text>}
      {safeLink(selected.graylog_url) && <Link href={safeLink(selected.graylog_url)!} isExternalLink>Mở log gốc trong Graylog</Link>}
    </VStack></Section>
    <Section variant="muted" padding={5}><HStack gap={8} wrap="wrap"><VStack gap={1}><Text type="supporting" color="secondary">SỐ LẦN XUẤT HIỆN</Text><Heading level={3}>{selected.occurrences || 'Chưa đối soát'}</Heading></VStack>
      <VStack gap={1}><Text type="supporting" color="secondary">LẦN ĐẦU</Text><Text type="body">{time(selected.first_seen)}</Text></VStack>
      <VStack gap={1}><Text type="supporting" color="secondary">GẦN NHẤT</Text><Text type="body">{time(selected.last_seen)}</Text></VStack></HStack></Section>
    {standalone && selected.solution_proposal && <Section variant="muted" padding={5}><VStack gap={3}>
      <Heading level={3}>Đề xuất xử lý</Heading>
      <Text type="supporting">Phiên bản {selected.solution_proposal.revision} · {label(selected.solution_proposal.state)}</Text>
      <Text type="body">{selected.solution_proposal.solution}</Text>
      <Text type="supporting" color="secondary">Nội dung do GoClaw đề xuất; cần kiểm tra trước khi chuyển sang sửa lỗi.</Text>
      {selected.solution_proposal.reviews?.map((review,index) => <VStack key={index} gap={1}>
        <Text type="body">{label(review.decision)} · {review.actor}</Text>
        <Text type="supporting">{review.reason}</Text>
        <Text type="supporting" color="secondary">{time(new Date(review.occurred_at * 1000).toISOString())}</Text>
      </VStack>)}
      {selected.solution_review_allowed && selected.solution_proposal.state === 'proposed' && <VStack gap={2}>
        <TextInput label="Nhận xét hoặc lý do" value={solutionReason} onChange={setSolutionReason}/>
        <HStack gap={2} wrap="wrap"><Button label="Xác nhận phương án" onClick={() => reviewSolution('verified')} isLoading={busy}/>
          <Button label="Từ chối phương án" variant="secondary" onClick={() => reviewSolution('rejected')} isLoading={busy}/></HStack>
      </VStack>}
    </VStack></Section>}
    <Divider/><VStack gap={3}><Heading level={3}>Phân tích & tái hiện</Heading>
      {(['investigation','reproduction'] as const).map(key => {const a = selected.axes[key]; return <VStack key={key} gap={1}>
        <Text type="label">{names[key]} · {label(a?.state)}</Text>
        <Text type="body">{typeof a?.reason === 'string' ? a.reason : 'Chưa có thông tin được xác nhận.'}</Text>
        {typeof a?.evidence === 'string' && <Text type="supporting">Bằng chứng: {a.evidence}</Text>}
        {a?.source && <Text type="supporting" color="secondary">Nguồn: {a.source} · {time(a.observed_at)}</Text>}</VStack>;})}</VStack>
    <Divider/><VStack gap={3}><Heading level={3}>Xử lý & thay đổi mã</Heading>
      <Text type="body">Archon: {label(selected.axes.execution?.state)}{typeof selected.axes.execution?.reason === 'string' ? ` · ${selected.axes.execution.reason}` : ''}</Text>
      {typeof selected.axes.execution?.failure_node === 'string' && <Text type="body">Bước lỗi: {selected.axes.execution.failure_node}</Text>}
      <Text type="supporting" color="secondary">Archon run: {selected.archon_run ? `${label(selected.archon_run.state)}${selected.archon_run.failure_kind ? ` (${selected.archon_run.failure_kind})` : ''}` : 'Chưa có thông tin run'}</Text>
      {selected.archon_run?.run_id && <Text type="supporting" color="secondary">Mã run: {selected.archon_run.run_id}</Text>}
      {selected.dispatch_claim?.state === 'failed' && <VStack gap={2}>
        <Text type="body">Run thất bại đã được đối soát. Người có quyền có thể mở claim để cho phép xử lý lại.</Text>
        <TextInput label="Lý do cho phép xử lý lại" value={releaseReason} onChange={setReleaseReason}/>
        <Button label="Mở claim để xử lý lại" onClick={releaseFailedClaim} isLoading={busy}/>
      </VStack>}
      {selected.issues.length === 0 && <Text type="body">GitLab issue: Chưa có dữ liệu</Text>}
      {selected.issues.map(i => <Text key={`${i.gitlab_project_id}-${i.issue_iid}`} type="body">Issue {i.gitlab_project_id} #{i.issue_iid}: {label(i.state)}</Text>)}
      {!!selected.issue_observations?.length && <VStack gap={2}>
        <Text type="label">Issue chờ xác nhận</Text>
        <Text type="supporting">Kiểm tra issue và bằng chứng trước khi xác nhận liên kết.</Text>
        <TextInput label="Lý do xác nhận issue" value={issueReason} onChange={setIssueReason}/>
        {selected.issue_observations.map(o => <HStack key={`${o.call_id}-${o.tool_call_id}`} gap={2} wrap="wrap">
          <Text type="body">Project {o.project_id} · Issue #{o.issue_iid}</Text>
          <Button label="Xác nhận liên kết" onClick={() => confirmObservation(o)} isLoading={busy}/>
        </HStack>)}
      </VStack>}
      {selected.mr_link_review_required && <Text type="body">⚠️ Cần xác nhận lại liên kết MR: message liên quan nhiều bug.</Text>}
      {selected.merge_requests.length === 0 && <Text type="body">Merge request: Chưa có dữ liệu</Text>}
      {selected.merge_requests.map(m => <Text key={`${m.mr_id}-${m.url}`} type="body">MR !{m.mr_id}: {label(m.state)}{safeLink(m.url) && <> · <Link href={safeLink(m.url)!} isExternalLink>Xem MR</Link></>}</Text>)}
      <Text type="body">CI: {label(selected.ci?.state)} {safeLink(selected.ci?.url) && <Link href={safeLink(selected.ci?.url)!} isExternalLink>Xem pipeline</Link>}</Text>
      {selected.ci && <Text type="supporting" color="secondary">{ciContext(selected.ci)}</Text>}
      <Text type="body">OCR: {ocrLabel(selected.ocr)}</Text>
      {selected.ocr?.head_sha && <Text type="supporting" color="secondary">{selected.ocr.mr_id ? `MR !${selected.ocr.mr_id} · ` : ''}Commit review: {selected.ocr.head_sha.slice(0,12)} · Nguồn: {selected.ocr.source || 'chưa rõ'} · {time(selected.ocr.observed_at)}</Text>}
      <Text type="body">Triển khai: {selected.deployments.length ? selected.deployments.map(d => `${d.environment}: ${d.stale_since ? 'dữ liệu cũ' : label(d.state)}`).join(', ') : 'Chưa có bằng chứng'}</Text>
    </VStack><Divider/>{timeline}</VStack>;
  const detail = selected ? <VStack gap={5}>
    <VStack gap={1}><Text type="supporting" color="secondary">BUG REGISTRY / CHI TIẾT</Text><Heading level={2}>{activeBug ? `BUG-${activeBug.bug_number}` : selected.bug_id || 'Chi tiết bug'}</Heading>
      <Text type="large">{selected.title || 'Chưa có nội dung lỗi'}</Text>
      {safeLink(selected.graylog_url) && <Link href={safeLink(selected.graylog_url)!} isExternalLink>Xem log gốc trên Graylog</Link>}
      {currentSignal && <HStack gap={2} vAlign="center"><StatusDot variant={currentSignal.variant} label={currentSignal.label}/><Text type="body">{currentSignal.label}</Text></HStack>}
      {activeBug?.has_open_mr && activeBug.states.execution === 'failed' && <Text type="supporting">Có MR đang chờ merge</Text>}
      <Text type="supporting" color="secondary">Cập nhật gần nhất: {time(selected.updated_at)} · Nguồn: Registry</Text>
      {error && <Text type="supporting">Không làm mới được; thông tin đang hiển thị có thể đã cũ.</Text>}</VStack>
    <TabList value={tab} onChange={setTab} role="tablist"><Tab value="overview" label="Tổng quan" panelId="bug-panel"/><Tab value="timeline" label="Lịch sử" panelId="bug-panel"/><Tab value="related" label="Liên quan" panelId="bug-panel"/></TabList>
    <Section id="bug-panel" role="tabpanel" padding={6} variant="section" aria-label="Chi tiết bug">{tab === 'overview' ? overview : tab === 'timeline' ? timeline : <VStack gap={3}><Heading level={3}>Bug có thể liên quan</Heading>
      <Text type="supporting" color="secondary">Gợi ý cần được kiểm tra; không tự động coi là trùng.</Text>
      {selected.candidates.length ? selected.candidates.map(c => c.id ? <ClickableCard key={c.id} label={`Mở ${c.bug_id}`} variant="muted" padding={3} onClick={() => open(c.id!)}><VStack gap={1}><HStack gap={3} vAlign="center"><Text type="body">{c.bug_id}</Text><Text type="supporting" color="secondary">{c.occurrences ? `${c.occurrences} lần` : 'Chưa đối soát log'}{c.last_seen ? ` · Gần nhất ${time(new Date(c.last_seen * 1000).toISOString())}` : ''}</Text></HStack><Text type="supporting" color="secondary">{c.reason}</Text></VStack></ClickableCard> : <Text key={c.bug_id} type="body">{c.bug_id} · {c.reason}</Text>) : <Text type="body">Chưa có ứng viên trùng hiển thị.</Text>}</VStack>}</Section>
  </VStack> : <Section padding={8} variant="muted"><VStack gap={2}><Heading level={2}>Mọi thứ về một bug, ở một nơi</Heading>
    <Text type="body">Kết nối và chọn một bug để xem phân tích, lần sửa, MR và bằng chứng triển khai.</Text>
    <Text type="supporting" color="secondary">{standalone ? 'Dữ liệu thuộc dự án được cấu hình cho Registry.' : 'Dữ liệu được giới hạn theo quyền truy cập channel Buzz.'}</Text></VStack></Section>;
  return <AppShell><Layout height={compact ? 'auto' : 'fill'} contentWidth="90rem" padding={compact ? 3 : 6}
    header={<LayoutHeader hasDivider><HStack gap={4} hAlign="between" vAlign="center" wrap="wrap"><VStack gap={0.5}><Heading level={1}>Bug Registry</Heading><Text type="supporting" color="secondary">Một góc nhìn cho vòng đời bug</Text></VStack><Text type="supporting" color="secondary">{standalone ? 'Dự án Registry' : `${project || 'Chưa chọn dự án'} · Buzz channel`}</Text></HStack></LayoutHeader>}
    start={compact ? undefined : <LayoutPanel hasDivider width="23rem" role="navigation" label="Danh sách bug">{list}</LayoutPanel>}
    content={<LayoutContent label="Chi tiết bug">{compact ? <VStack gap={6}>{list}<Divider/>{detail}</VStack> : detail}</LayoutContent>}/></AppShell>;
}

createRoot(document.getElementById('root')!).render(<Theme theme={themes[defaultThemeSlug]}><App/></Theme>);
