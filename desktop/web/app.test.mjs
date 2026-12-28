import './decoded-fields.test.mjs';
import './questions.test.mjs';
import './point-search.test.mjs';
import './register-search.test.mjs';
import './topology.test.mjs';
// Exercise the actual app controller with a small DOM/transport double. This
// proves request/render binding, not browser layout or live HTTP qualification.
import nodeTest from 'node:test';
import {indexedPage, workspaceMarks, workspaceOracle} from './workspace-dom.test.mjs';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {Element, harness, moduleGraph, page, status, transactionUI, walk} from './dom-harness.test.mjs';
const test=(name,fn)=>nodeTest(name,{timeout:3000},fn);

function detail(job){return {event:{sequence:'1',kind:'packet.observed',status:'observed',evidence:{packets:[{frame:'1'}],spans:[],reconstructed_sha256:job}},parents:[],children:[],spans:[],truncated:false};}
function packet(job){return {hex:job==='A'?'41':'42',source_start:'0',captured_length:'1'};}
function deferred(){let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};}
function barrier(){const entered=deferred(),reply=deferred();return {entered:entered.promise,wait(){entered.resolve();return reply.promise;},resolve:reply.resolve,reject:reply.reject};}
const caseData={cases:[{id:'case-A',layer:'container',kind:'research',rationale:'Synthetic case',specifications:['spec-A']}],specifications:{'spec-A':{title:'Synthetic specification'}}};
function caseReply(path){if(path==='audit')return {family_count:1,case_count:1,maintenance_status:'registered',qualification_status:'unqualified'};if(path==='catalog')return caseData;}
async function openCase(ui){await ui.run("S.view='Case catalog'; render()");const row=walk(ui.roots.get('main')).find(n=>n.attrs.tabindex=== '0'&&n.textContent.includes('case-A'));assert.ok(row,'Missing catalog case');await ui.click(row);}
function pairControls(ui){const nodes=walk(ui.roots.get('main'));return {left:nodes.find(n=>n.attrs.id==='left-view'),right:nodes.find(n=>n.attrs.id==='right-view')};}
function choosePair(ui,left,right){const controls=pairControls(ui);controls.left.value=left;controls.right.value=right;for(const n of [controls.left,controls.right])for(const handler of n.events.get('change')??[])handler();}
function researchReply(path){if(path==='research/list')return {interpretations:['a','b','c','d'].map(id=>({id,producer:{id:'parser-'+id,version:'1'}})),errors:[],examined:4,next:'d',has_more:false};}
function report(pair){return {rows:[{layer:'packet',key:pair,field:'pair',result:'equal',left:pair,right:pair}],first_semantic_divergence:null};}


test('same-job status callers share one pending read and later complete status remains current',async()=>{
  const cut=barrier();let calls=0;
  const ui=harness((path,args)=>{assert.equal(path,'status');calls++;return calls===1?cut.wait():Promise.resolve(status('complete'));});
  const first=ui.run("selectJob('A'); safe(()=>poll())");await cut.entered;const second=ui.run("safe(()=>poll())");assert.equal(calls,1);
  cut.resolve(status());await Promise.all([first,second]);assert.equal(ui.run('S.status.state'),'running');
  await ui.run('poll()');assert.equal(calls,2);assert.equal(ui.run('S.status.state'),'complete');assert.equal(ui.roots.get('cancel').disabled,true);
});
test('overview and actual background interval share pending status without suppressing valid rendering',async()=>{
  for(const state of ['running','complete']){
    const cut=barrier();let calls=0;
    const ui=harness((path,args)=>{if(path==='status'){calls++;return calls===1?cut.wait():Promise.resolve(status(state));}assert.equal(path,'overview');return Promise.resolve({first_ns:null,last_ns:null,states:{},protocols:{}});});
    ui.run("selectJob('A')");ui.run(`S.status=${JSON.stringify(status())}`);
    const rendering=ui.run('safe(()=>render())');await cut.entered;const background=ui.interval();assert.equal(calls,1);
    cut.resolve(status(state));await Promise.all([rendering,background]);
    assert.match(ui.roots.get('main').textContent,/Capture identity & coverage/);assert.match(ui.roots.get('main').textContent,/Evidence states/);assert.equal(ui.run('S.status.state'),state);assert.equal(ui.roots.get('cancel').disabled,state==='complete');assert.equal(ui.roots.get('notice').textContent,'');
  }
});
test('status sharing rechecks each render binding and isolates job generations',async()=>{
  const cut=barrier();const calls=[];
  const ui=harness((path,args)=>{calls.push([path,args.job]);return args.job==='A'?cut.wait():Promise.resolve(status('complete'));});
  const old=ui.run("selectJob('A'); S.renderRequest=1; safe(()=>poll(jobBinding(null,1)))");await cut.entered;
  await ui.run("selectJob('B'); poll()");ui.run("notice('Current job')");cut.reject(new Error('Old status failed'));await old;
  assert.equal(ui.run('S.status.state'),'complete');assert.equal(ui.roots.get('notice').textContent,'Current job');assert.deepEqual(calls,[['status','A'],['status','B']]);
});
test('a superseded render cannot publish shared status or its error; the current caller still progresses',async()=>{
  for(const outcome of ['success','error']){
    const cut=barrier();let held=true;
    const ui=harness((path,args)=>caseReply(path)??(held?cut.wait():Promise.resolve(status('complete'))));
    const old=ui.run("selectJob('A'); safe(()=>render())");await cut.entered;
    await ui.run("S.view='Case catalog'; render()");ui.run("notice('Current catalog')");held=false;
    if(outcome==='error')cut.reject(new Error('Superseded render failed'));else cut.resolve(status('complete'));await old;
    assert.equal(ui.run('S.status'),null);assert.equal(ui.roots.get('notice').textContent,'Current catalog');assert.match(ui.roots.get('main').textContent,/Specification & adversarial case ledger/);
    await ui.run('poll()');assert.equal(ui.run('S.status.state'),'complete');
  }
});
test('current shared status errors remain visible and clear the request for a valid retry',async()=>{
  const cut=barrier();let held=true;const ui=harness(()=>held?cut.wait():Promise.resolve(status('complete')));
  const pending=ui.run("selectJob('A'); safe(()=>poll())");await cut.entered;cut.reject(new Error('Current status failed'));await pending;
  assert.equal(ui.roots.get('notice').textContent,'Current status failed');held=false;await ui.run('poll()');assert.equal(ui.run('S.status.state'),'complete');
});

test('opening a case rejects delayed event and packet inspection replies; later inspection works',async()=>{
  for(const delayed of ['event','packet']){
    const cut=barrier(),calls=[];let hold=true;
    const ui=harness((path,args)=>{calls.push(path);return caseReply(path)??(hold&&path===delayed?cut.wait():Promise.resolve(path==='event'?detail('A'):packet('A')));});
    const pending=ui.run("selectJob('A'); safe(()=>inspect('1'))");await cut.entered;
    await openCase(ui);const before=ui.roots.get('inspector').textContent;assert.match(before,/Research casecase-A/);
    hold=false;cut.resolve(delayed==='event'?detail('A'):packet('A'));await pending;
    assert.equal(ui.roots.get('inspector').textContent,before);assert.equal(ui.roots.get('notice').textContent,'');
    if(delayed==='event')assert.equal(calls.filter(p=>p==='packet').length,0);
    await ui.run("inspect('1')");assert.match(ui.roots.get('inspector').textContent,/EVENT 1 · RUN A/);assert.match(ui.roots.get('inspector').textContent,/41 /);
  }
});
test('opening a case suppresses late inspection errors and retained inspector controls',async()=>{
  const cut=barrier(),calls=[];let hold=false;
  const ui=harness((path,args)=>{calls.push(path);return caseReply(path)??(hold&&path==='packet'?cut.wait():Promise.resolve(path==='event'?detail('A'):packet('A')));});
  await ui.run("selectJob('A'); inspect('1')");const oldFrame=ui.button('inspector','Frame 1');hold=true;
  const pending=ui.click(oldFrame);await cut.entered;await openCase(ui);ui.run("notice('Current case')");
  cut.reject(new Error('Old packet failed'));await pending;const count=calls.length;await ui.click(oldFrame);
  assert.equal(calls.length,count);assert.equal(ui.roots.get('notice').textContent,'Current case');assert.match(ui.roots.get('inspector').textContent,/Research case/);
});
test('catalog navigation preserves the current inspector until a case is opened',async()=>{
  const ui=harness((path,args)=>Promise.resolve(caseReply(path)??(path==='event'?detail('A'):packet('A'))));
  await ui.run("selectJob('A'); inspect('1')");const before=ui.roots.get('inspector').textContent;
  await ui.run("S.view='Case catalog'; render()");assert.equal(ui.roots.get('inspector').textContent,before);
  await ui.click(ui.button('inspector','Frame 1'));assert.match(ui.roots.get('inspector').textContent,/41 /);
});
test('superseded packet and reverse replies and errors cannot replace current hex or notices',async()=>{
  for(const delayed of ['packet','reverse'])for(const outcome of ['success','error']){
    const cut=barrier();let hold=false;
    const ui=harness((path,args)=>{if(hold&&path===delayed)return cut.wait();if(path==='event'){const d=detail('A');d.event.evidence.packets.push({frame:'2'});return Promise.resolve(d);}return Promise.resolve(path==='reverse'?{rows:[]}:packet('A'));});
    await ui.run("selectJob('A'); inspect('1')");hold=true;
    const pending=ui.click(ui.button('inspector',delayed==='packet'?'Frame 2':'Derived from viewport'));await cut.entered;
    hold=false;await ui.click(ui.button('inspector','Frame 1'));ui.run("notice('Current viewport')");const before=ui.roots.get('inspector').textContent;
    if(outcome==='error')cut.reject(new Error('Superseded request failed'));else cut.resolve(delayed==='packet'?packet('B'):{rows:[{sequence:'99'}]});await pending;
    assert.equal(ui.roots.get('notice').textContent,'Current viewport');assert.equal(ui.roots.get('inspector').textContent,before);assert.match(before,/Packet 1/);
  }
});
test('current packet and reverse errors remain visible and the next valid request works',async()=>{
  for(const path of ['packet','reverse']){
    let fail=false;const ui=harness((name,args)=>{if(fail&&name===path)return Promise.reject(new Error('Current request failed'));return Promise.resolve(name==='event'?detail('A'):name==='reverse'?{rows:[]}:packet('A'));});
    await ui.run("selectJob('A'); inspect('1')");fail=true;await ui.click(ui.button('inspector',path==='packet'?'Frame 1':'Derived from viewport'));
    assert.equal(ui.roots.get('notice').textContent,'Current request failed');fail=false;await ui.click(ui.button('inspector',path==='packet'?'Frame 1':'Derived from viewport'));assert.match(ui.roots.get('inspector').textContent,path==='packet'?/41 /:/No direct source-span derivatives/);
  }
});
test('research comparisons suppress older success and failure; newest pair remains usable',async()=>{
  for(const outcome of ['success','error']){
    const cut=barrier();const ui=harness((path,args)=>researchReply(path)??(args.left==='a'?cut.wait():Promise.resolve(report(args.left+'/'+args.right))));
    await ui.run("selectJob('A'); research(document.querySelector('#main'),jobBinding())");
    const pending=ui.click(ui.button('main','Compare fields'));await cut.entered;choosePair(ui,'c','d');await ui.click(ui.button('main','Compare fields'));
    ui.run("notice('Current comparison')");const before=ui.roots.get('main').textContent;assert.match(before,/c\/d/);
    if(outcome==='error')cut.reject(new Error('Old comparison failed'));else cut.resolve(report('a/b'));await pending;
    assert.equal(ui.roots.get('main').textContent,before);assert.equal(ui.roots.get('notice').textContent,'Current comparison');assert.equal(ui.run('S.report.rows[0].left'),'c/d');
  }
});
test('changing a research pair invalidates pending responses even after changing it back',async()=>{
  for(const outcome of ['success','error']){
    const cut=barrier();const ui=harness((path,args)=>researchReply(path)??cut.wait());
    await ui.run("selectJob('A'); research(document.querySelector('#main'),jobBinding())");const pending=ui.click(ui.button('main','Compare fields'));await cut.entered;
    choosePair(ui,'c','d');choosePair(ui,'a','b');ui.run("notice('Pair changed')");
    if(outcome==='error')cut.reject(new Error('Obsolete pair failed'));else cut.resolve(report('a/b'));await pending;
    assert.equal(ui.run('S.report'),null);assert.equal(ui.roots.get('notice').textContent,'Pair changed');assert.ok(!ui.roots.get('main').textContent.includes('No differences within compared fields'));
  }
});
test('a rendered research report exports its compared pair after controls change',async()=>{
  const calls=[];const ui=harness((path,args)=>{calls.push([path,args]);if(path==='research/export')throw new Error('Export transport boundary');return Promise.resolve(researchReply(path)??report(args.left+'/'+args.right));});
  await ui.run("selectJob('A'); research(document.querySelector('#main'),jobBinding())");await ui.click(ui.button('main','Compare fields'));choosePair(ui,'c','d');
  const ack=walk(ui.roots.get('main')).find(n=>n.attrs.id==='raw-ack');ack.checked=true;await ui.click(ui.button('main','Export adjudication bundle'));
  const [,args]=calls.find(([path])=>path==='research/export');assert.equal(args.left,'a');assert.equal(args.right,'b');assert.equal(args.job,'A');assert.equal(args.include_raw_capture,true);
  assert.match(ui.roots.get('main').textContent,/Compared interpretation AaCompared interpretation Bb/);
});

test('retained inspector buttons cannot read the next job; same-frame new job works',async()=>{
  const calls=[];const ui=harness(async(path,args)=>{calls.push([path,args.job]);return path==='event'?detail(args.job):packet(args.job);});
  await ui.run("selectJob('A'); inspect('1')");const oldFrame=ui.button('inspector','Frame 1');
  assert.match(ui.roots.get('inspector').textContent,/RUN A/);
  ui.run("selectJob('B')");assert.equal(ui.roots.get('inspector').children.length,0);
  await ui.click(oldFrame);assert.deepEqual(calls,[['event','A'],['packet','A']]);
  await ui.run("inspect('1')");assert.match(ui.roots.get('inspector').textContent,/RUN B/);assert.match(ui.roots.get('inspector').textContent,/42 /);
  assert.deepEqual(calls.slice(-2),[['event','B'],['packet','B']]);
});
test('late event and packet responses cannot repopulate a changed job',async()=>{
  for(const delayed of ['event','packet']){
    let release;const ui=harness((path,args)=>args.job==='A'&&path===delayed?new Promise(resolve=>{release=()=>resolve(path==='event'?detail('A'):packet('A'));}):Promise.resolve(path==='event'?detail(args.job):packet(args.job)));
    const pending=ui.run("selectJob('A'); safe(()=>inspect('1'))");
    // Allow the event reply to reach the packet request when that is the cut.
    for(let i=0;i<8&&!release;i++)await Promise.resolve();assert.ok(release);
    await ui.run("selectJob('B'); inspect('1')");const before=ui.roots.get('inspector').textContent;
    release();await pending;assert.equal(ui.roots.get('inspector').textContent,before);assert.match(before,/RUN B/);
  }
});
test('late failures from a changed job do not replace current notices',async()=>{
  let reject;const ui=harness((path,args)=>args.job==='A'?new Promise((_resolve,no)=>{reject=no;}):Promise.resolve(path==='event'?detail(args.job):packet(args.job)));
  const pending=ui.run("selectJob('A'); safe(()=>inspect('1'))");await ui.run("selectJob('B'); inspect('1')");
  reject(new Error('Old job failed'));await pending;assert.equal(ui.roots.get('notice').textContent,'');assert.match(ui.roots.get('inspector').textContent,/RUN B/);
});
test('research receipt paging preserves selected interpretations and reports errors',async()=>{
  const calls=[];const row=(id)=>({id,producer:{id:'parser-'+id,version:'1'}});
  const ui=harness(async(path,args)=>{calls.push([path,args]);if(path==='research/list')return args.after?{interpretations:[row('b')],errors:[{id:'bad',status:'UNREADABLE'}],examined:2,next:'bad',has_more:false}:{interpretations:[row('a')],errors:[],examined:1,next:'a',has_more:true};return {rows:[],first_semantic_divergence:null};});
  await ui.run("selectJob('A'); research(document.querySelector('#main'),jobBinding())");
  const next=ui.button('main','Next receipts →');await ui.click(next);
  const left=walk(ui.roots.get('main')).find(n=>n.attrs.id==='left-view');
  assert.deepEqual(left.options.map(o=>o.value),['b','a']);assert.equal(left.value,'a');
  assert.match(ui.roots.get('main').textContent,/Unreadable research receipt/);assert.match(ui.roots.get('main').textContent,/End of listing/);
  assert.deepEqual(calls.filter(c=>c[0]==='research/list').map(c=>[c[1].job,c[1].after,c[1].limit]),[['A','',100],['A','a',100]]);
  left.value='b';await ui.click(ui.button('main','Compare fields'));
  assert.equal(calls.at(-1)[1].left,'b');assert.equal(calls.at(-1)[1].job,'A');assert.ok(left.options.length<=101);
});

test('a view the server cannot serve is taken out of the rail', async () => {
  const ui = harness(() => Promise.resolve({}));
  assert.match(ui.roots.get('nav').textContent, /Case catalog/);
  ui.run("S.view='Case catalog'; hideView('Case catalog')");
  assert.doesNotMatch(ui.roots.get('nav').textContent, /Case catalog/);
  assert.match(ui.roots.get('nav').textContent, /Research/);
  assert.equal(ui.run('S.view'), 'Overview');
  await ui.run('render()');
  assert.match(ui.roots.get('main').textContent, /No capture selected/);
});

// The names a module refers to: identifiers that are not property names after a dot, not
// object-literal keys, and not inside a comment, a string or the text of a template literal.
function referencedNames(source) {
  const names = new Set();
  let previous = '';
  let i = 0;
  const scan = inTemplate => {
    for (let depth = 0; i < source.length; ) {
      const c = source[i];
      const word = /^[\w$]+/.exec(source.slice(i, i + 64))?.[0];
      if (source.startsWith('//', i)) i = source.indexOf('\n', i);
      else if (source.startsWith('/*', i)) i = source.indexOf('*/', i) + 2;
      else if (/\s/.test(c)) i++;
      else if (c === "'" || c === '"') {
        for (i++; source[i] !== c; ) i += source[i] === '\\' ? 2 : 1;
        i++;
        previous = 'string';
      } else if (c === '`') {
        for (i++; source[i] !== '`'; ) {
          if (source.startsWith('${', i)) {
            i += 2;
            scan(true);
          } else i += source[i] === '\\' ? 2 : 1;
        }
        i++;
        previous = 'string';
      } else if (c === '/' && /^([(,=:[!&|?{};]|return)?$/.test(previous)) {
        // A regular expression literal: a slash where an operand is expected.
        for (let inClass = false; source[++i] !== '/' || inClass; ) {
          if (source[i] === '\\') i++;
          else if (source[i] === '[') inClass = true;
          else if (source[i] === ']') inClass = false;
        }
        for (i++; /[a-z]/.test(source[i]); ) i++;
        previous = 'regex';
      } else if (word) {
        const key = /^\s*:/.test(source.slice(i + word.length)) && /^[{,]$/.test(previous);
        if (!/^\d/.test(word) && !key && previous !== '.' && previous !== '?.') names.add(word);
        previous = word;
        i += word.length;
      } else {
        if (inTemplate && c === '}' && depth === 0) {
          i++;
          return;
        }
        if (c === '{') depth++;
        if (c === '}') depth--;
        previous = ['...', '?.'].find(p => source.startsWith(p, i)) ?? c;
        i += previous.length;
      }
    }
  };
  scan(false);
  return names;
}

test('the scanner behind the import check tells references from keys, properties and text', () => {
  const source = [
    "import {a} from './x.mjs'; // comment names nothing",
    'const made = {key: value, other: cond ? yes : no, short, ...rest};',
    "made.property?.deeper['text names nothing'];",
    'const text = `template ${inner + `${nested}`} names nothing`;',
    'const pattern = /[/"]slash$/i.test(subject) / divisor;'
  ].join('\n');
  assert.deepEqual(
    [...referencedNames(source)].sort(),
    [
      ...['a', 'cond', 'const', 'divisor', 'from', 'import', 'inner', 'made', 'nested', 'no'],
      ...['pattern', 'rest', 'short', 'subject', 'text', 'value', 'yes']
    ]
  );
});

test('every module imports the names it uses from other modules, and nothing else', () => {
  const modules = moduleGraph();
  assert.ok(modules.length > 5, 'app.js is expected to be split into modules');
  for (const m of modules) {
    const used = referencedNames(m.body);
    const imported = new Map(m.imports.flatMap(i => i.names.map(n => [n, i.from])));
    for (const [name, from] of imported) {
      assert.ok(used.has(name), `${m.name} imports ${name} from ${from} but does not use it`);
    }
    for (const other of modules) {
      if (other === m) continue;
      for (const name of other.declared) {
        if (!used.has(name) || m.declared.includes(name)) continue;
        // A local name that repeats a top-level name of another module also lands here:
        // rename the local, so that the name means one thing in this directory.
        const message = `${m.name} uses ${name}, a top-level name of ${other.name}`;
        assert.equal(imported.get(name), other.name, message + ', without importing it');
      }
    }
  }
});

test('the real module graph starts without a research catalog and draws every view', async () => {
  const {roots, document} = page();
  const rustOption = new Element('option');
  const select = document.querySelector;
  Object.assign(document, {
    createElement: t => Object.assign(new Element(t), {scrollTop: 0, clientHeight: 0}),
    createElementNS: (_namespace, t) => new Element(t),
    querySelector: s => (s === '#mode option[value="rust"]' ? rustOption : select(s))
  });
  roots.set('captures', new Element('datalist'));
  const stored = [];
  const intervals = [];
  const requests = [];
  const event = detail('J').event;
  const replies = {
    config: {engine_available: false, research_catalog_available: false, workspace_available: true},
    'workspace/status': {snapshot: null, inputs: []},
    captures: {files: [{path: 'a.pcap', bytes: '24'}]},
    jobs: {jobs: [{id: 'J', source_name: 'a.pcap', state: 'complete'}]},
    start: {id: 'J', mode: 'container'},
    cancel: {},
    status: status('complete'),
    overview: {first_ns: '1', last_ns: '2', states: {observed: '1'}, protocols: {}},
    frames: {rows: [], next: '0', has_more: false},
    query: {rows: [event], next: '1', has_more: false},
    event: detail('J'),
    packet: packet('A'),
    reverse: {rows: [event]},
    timeline: {buckets: [{start_ns: '1', count: 1}], unknown: '0', scope: 'page', has_more: false},
    'research/list': researchReply('research/list'),
    'research/compare': report('a/b')
  };
  const browser = {
    document,
    Node: Element,
    location: {hash: '#token=T', pathname: '/'},
    sessionStorage: {getItem: () => null, setItem: (...pair) => stored.push(pair)},
    history: {replaceState: (...state) => stored.push(state)},
    requestAnimationFrame: fn => fn(),
    setInterval: fn => intervals.push(fn),
    fetch: async (url, init) => {
      const path = new URL(url, 'http://127.0.0.1').pathname.slice('/api/'.length);
      requests.push([init.method ?? 'GET', path, init.headers.Authorization]);
      assert.ok(path in replies, 'unexpected request for ' + path);
      return {ok: true, json: async () => replies[path]};
    }
  };
  const saved = Object.keys(browser).map(name => [
    name,
    Object.getOwnPropertyDescriptor(globalThis, name)
  ]);
  for (const [name, value] of Object.entries(browser)) {
    Object.defineProperty(globalThis, name, {value, configurable: true, writable: true});
  }
  const main = () => roots.get('main').textContent;
  const fire = (node, kind) => node.events.get(kind)[0]();
  const navButton = name => walk(roots.get('nav')).find(n => n.attrs['data-view'] === name);
  try {
    await import('./app.js');
    for (let turn = 0; turn < 100 && !main(); turn++) await new Promise(setImmediate);

    // The first load: the token is adopted and scrubbed, and the catalog view is not offered.
    assert.match(main(), /Capture directory.*a.pcap/);
    assert.deepEqual(requests[0], ['GET', 'config', 'Bearer T']);
    assert.deepEqual(stored, [
      ['pcap-token', 'T'],
      [null, '', '/']
    ]);
    assert.equal(navButton('Case catalog'), undefined);
    assert.equal(rustOption.disabled, true);
    assert.equal(roots.get('capture').value, 'a.pcap');
    assert.match(roots.get('notice').textContent, /^Rust engine is not configured/);

    await fire(roots.get('start'), 'click');
    const started = /^Container inspection only/;
    assert.match(roots.get('notice').textContent, started);
    assert.ok(requests.some(r => r[0] === 'POST' && r[1] === 'start'));

    const headings = {
      'Capture library': /Capture directory.*a.pcap/,
      'Packet inspector': /Indexing packets|Traffic/,
      'Overview': /Capture identity & coverage.*Evidence states/,
      'Packets & events': /KEYSET PAGINATION.*1 rows in this page/,
      'Flows & sessions': /KEYSET PAGINATION.*1 rows in this page/,
      'Protocols': /KEYSET PAGINATION.*1 rows in this page/,
      'Transactions': /KEYSET PAGINATION.*1 rows in this page/,
      'Timeline': /Capture-time timeline.*Unknown timestamps/,
      'Issues': /KEYSET PAGINATION.*1 rows in this page/,
      'Investigator': /Local inputs.*Investigation snapshot/,
      'Research': /Parser differential research.*4 receipts examined/
    };
    assert.deepEqual(
      roots.get('nav').children.map(b => b.attrs['data-view']),
      Object.keys(headings)
    );
    for (const [view, heading] of Object.entries(headings)) {
      await fire(navButton(view), 'click');
      assert.equal(roots.get('title').textContent, view);
      assert.match(main(), heading);
      // A view that failed would have put its error here.
      assert.match(roots.get('notice').textContent, started);
    }

    const compare = walk(roots.get('main')).find(n => n.textContent === 'Compare fields');
    await fire(compare, 'click');
    assert.match(main(), /No differences within compared fields/);

    await fire(navButton('Packets & events'), 'click');
    await fire(
      walk(roots.get('main')).find(n => n.attrs['data-seq'] === '1'),
      'click'
    );
    assert.match(roots.get('inspector').textContent, /EVENT 1 · RUN J.*Packet 1 · hash checked/s);
    const derived = walk(roots.get('inspector')).find(
      n => n.tag === 'button' && n.textContent === 'Derived from viewport'
    );
    await fire(derived, 'click');
    assert.match(roots.get('inspector').textContent, /Direct span-derived events: #1/);

    roots.get('jobs').value = 'J';
    await fire(roots.get('jobs'), 'change');
    await fire(roots.get('cancel'), 'click');
    assert.ok(requests.some(r => r[0] === 'POST' && r[1] === 'cancel'));
    assert.equal(intervals.length, 1);
    assert.equal(intervals[0](), undefined, 'a finished job is not followed');
    assert.match(roots.get('notice').textContent, started);
    assert.ok(requests.some(r => r[0] === 'POST' && r[1] === 'workspace/status'));
    assert.ok(requests.every(r => r[2] === 'Bearer T'));
  } finally {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});

// The transport double supplies the field references. The packet data is read
// independently from the little-endian PCAP fixtures, including all headers.
function fixturePackets(name, omitted) {
  const src = readFileSync(new URL('../../fixtures/semantics/' + name + '.pcap', import.meta.url));
  const packets = [];
  for (let pos = 24; pos < src.length;) {
    const end = pos + 16 + src.readUInt32LE(pos + 8);
    const hex = omitted ? null : src.subarray(pos + 16, end).toString('hex');
    packets.push({member: 0, frame: String(packets.length + 1), hex});
    pos = end;
  }
  return packets;
}

function sampleBundle(name, omitted = false, transaction = '0') {
  const modbus = name.startsWith('modbus');
  const conflict = name.endsWith('conflict');
  const gap = name.endsWith('gap');
  const references = [];
  function reference(data) {
    const sha256 = (references.length + 1).toString(16).padStart(64, '0');
    references.push({...data, sha256});
    return sha256;
  }
  const span = (frame, packet_offset) => reference({
    type: 'span', member: 0, frame: String(frame), packet_offset, length: 1
  });
  const derived = (kind, inputs) => reference({type: 'derived', kind, inputs});
  const fields = [];
  const observations = [];
  const undecoded = [];
  if (modbus) {
    for (const [role, key, value, witnesses] of [
      ['request', 'read_start_address', 43981, [span(4, 62), span(5, 54)]],
      ['response', 'register_value', 4660, [span(6, 63), span(7, 54)]]
    ]) {
      fields.push({role, name: key, value, witnesses, status: 'observed',
        reference: derived('field', witnesses)});
      for (const id of witnesses) {
        observations.push({direction: role === 'request' ? 0 : 1,
          offset: String(observations.length), length: '1', status: 'observed', witnesses: [id]});
      }
    }
  } else {
    const witnesses = gap ? [] : [span(6, 62), span(7, 62)];
    observations.push({direction: 1, offset: '9007199254740993', length: '1',
      status: gap ? 'missing' : conflict ? 'conflicting' : 'observed', witnesses});
    if (conflict || gap) {
      undecoded.push({direction: 1, ranges: [0],
        reason: gap ? 'missing_capture_bytes' : 'conflicting_capture_bytes'});
    } else {
      fields.push({name: 'link_crc_byte', role: 'response', value: 183, status: 'observed',
        witnesses, reference: derived('field', witnesses)});
    }
  }
  const pairing = {
    status: undecoded.length ? 'unpaired' : 'paired',
    reason: undecoded.length ? 'response_may_lie_in_transport_loss' : 'matching_identifiers_not_causality',
    boundaries: [], reference: derived('pairing', fields.map(f => f.reference))
  };
  return {
    bundle_sha256: (omitted ? 'a' : 'b').repeat(64), snapshot_sha256: 'c'.repeat(64),
    payload_bytes_omitted: omitted, flow: '2', protocol: modbus ? 'modbus' : 'dnp3',
    transaction, fields, observations, undecoded, references, pairing, interpretations: [],
    packets: fixturePackets(name, omitted)
  };
}

test('FC23 field selection highlights each exact split byte and omission clears every hex view', async () => {
  const ui = await transactionUI(omit => [sampleBundle('modbus_fc23_split', omit)]);
  const main = ui.roots.get('main');
  assert.match(main.textContent, /Observed bytes.*Decoded values.*Transaction pairing.*Interpretations/);
  assert.match(main.textContent, /Packet bytes included/);
  assert.match(main.textContent, /c{64}/);
  await ui.click(ui.find('read_start_address'));
  assert.deepEqual(ui.marks(), [['4', 'ab'], ['5', 'cd']]);
  await ui.click(ui.find('register_value'));
  assert.deepEqual(ui.marks(), [['6', '12'], ['7', '34']]);
  await ui.click(ui.button('inspector', 'Input 2 · Frame 7'));
  assert.deepEqual(ui.marks(), [['7', '34']]);
  await ui.click(ui.find('Omit payload bytes'));
  assert.match(main.textContent, /Payload bytes omitted.*Decoded values, addresses/);
  assert.match(main.textContent, /43981 · 0xabcd/);
  assert.deepEqual(ui.marks(), [['4'], ['5']]);
  await ui.click(ui.find('register_value'));
  assert.deepEqual(ui.marks(), [['6'], ['7']]);
  await ui.click(ui.find('Include packet bytes'));
  assert.deepEqual(ui.marks(), [['4', 'ab'], ['5', 'cd']]);
});

test('DNP3 duplicate witnesses, conflicting alternatives and a sequence gap remain distinct', async () => {
  const ui = await transactionUI(() => ['valid', 'conflict', 'gap']
    .map((kind, i) => sampleBundle('dnp3_split_' + kind, false, String(i))));
  const inspector = ui.roots.get('inspector');
  const main = ui.roots.get('main');
  await ui.click(ui.find('link_crc_byte'));
  assert.deepEqual(ui.marks(), [['6', 'b7'], ['7', 'b7']]);
  assert.match(inspector.textContent, /Duplicate witness/);
  await ui.click(ui.find('→'));
  assert.match(main.textContent, /conflicting_capture_bytes.*response_may_lie_in_transport_loss/);
  assert.doesNotMatch(main.textContent, /link_crc_byte|Limiting boundaries/);
  assert.deepEqual(ui.marks(), [['6', 'b7'], ['7', 'b6']]);
  assert.match(inspector.textContent, /Alternative 1.*Alternative 2/s);
  await ui.click(ui.find('→'));
  assert.match(main.textContent, /missing_capture_bytes/);
  assert.match(inspector.textContent, /9007199254740993, 9007199254740994.*Sequence gap/);
  assert.deepEqual(ui.marks(), []);
  await ui.click(ui.find('response_may_lie_in_transport_loss'));
  assert.match(inspector.textContent, /Transaction pairingunpaired/);
});

test('a reply that may belong to another request is shown as a candidate, and so is its address', async () => {
  const bundle = sampleBundle('modbus_fc23_split');
  bundle.pairing.reason = 'candidate_unverified_boundary';
  Object.assign(bundle.fields[1], {address: 100, address_reference: bundle.pairing.reference});
  const ui = await transactionUI(() => [bundle, sampleBundle('modbus_fc23_split', false, '1')]);
  const main = ui.roots.get('main');
  assert.match(main.textContent, /Transaction 0 · candidate.*Transaction 1 · paired/s);
  assert.match(main.textContent, /Register 100candidate/);
  assert.match(main.textContent, /candidate_unverified_boundarycandidatePart of the connection was not captured/);
  await ui.click(ui.find('Register 100'));
  assert.match(ui.roots.get('inspector').textContent, /Register 100candidate/);
  await ui.click(ui.find('→'));
  assert.doesNotMatch(main.textContent, /was not captured/);
});

test('the check names each basis, clears old results on failure and drops stale field replies', async () => {
  const cut = barrier();
  const calls = [];
  const bundle = sampleBundle('modbus_fc23_split');
  const ui = await transactionUI(() => [bundle], args => {
    calls.push(args);
    if (calls.length === 2) throw Error('limit_exceeded');
    if (calls.length === 3) return cut.wait();
    return {results: args.bases.map((basis, i) => ({
      basis, reference: args.references[0],
      outcome: ['verified', 'contradicted', 'unavailable'][i],
      reason: ['stored_value', 'record_sha256', 'producer_version'][i]
    }))};
  });
  const inspector = ui.roots.get('inspector');
  const check = () => ui.click(ui.button('inspector', 'Check references'));
  for (const input of walk(inspector).filter(n => n.tag === 'input')) input.checked = true;
  await check();
  assert.deepEqual(Array.from(calls[0].bases), ['stored_bundle', 'source_records', 'reproduced_derivation']);
  assert.deepEqual(Array.from(calls[0].references), [bundle.fields[0].reference]);
  assert.equal(calls[0].bundle_sha256, bundle.bundle_sha256);
  assert.match(inspector.textContent, /stored_bundleverified.*source_recordscontradicted.*record_sha256.*reproduced_derivationunavailable/);
  await check();
  assert.match(inspector.textContent, /No results.*limit_exceeded/);
  assert.doesNotMatch(inspector.textContent, /verified|contradicted/);
  const pending = check();
  await cut.entered;
  await ui.click(ui.find('register_value'));
  cut.reject(Error('obsolete failure'));
  await pending;
  assert.deepEqual(ui.marks(), [['6', '12'], ['7', '34']]);
  assert.doesNotMatch(ui.roots.get('notice').textContent, /obsolete failure/);
  await check();
  assert.deepEqual(Array.from(calls.at(-1).bases), ['stored_bundle']);
  assert.deepEqual(Array.from(calls.at(-1).references), [bundle.fields[1].reference]);
});

test('the inspector keeps member-local frame numbers distinct and refuses a stale field control', async () => {
  const first = sampleBundle('modbus_fc23_split');
  // Different members reuse the same local frame number.
  for (const item of [...first.packets, ...first.references.filter(r => r.type === 'span')]) {
    if (item.frame === '5') {
      item.member = 2;
      item.frame = '4';
    } else {
      item.member = 1;
    }
  }
  const ui = await transactionUI(() => [first, sampleBundle('dnp3_split_gap', false, '1')]);
  const retained = ui.find('read_start_address');
  assert.deepEqual(ui.marks(), [['4', 'ab'], ['4', 'cd']]);
  const inspector = ui.roots.get('inspector');
  assert.match(inspector.textContent, /Member 1 · Frame 4.*Member 2 · Frame 4/s);
  await ui.click(ui.find('→'));
  await ui.click(retained);
  assert.match(inspector.textContent, /Sequence gap/);
  assert.deepEqual(ui.marks(), []);
});

test('a stale bundle cannot replace another run or its notice', async () => {
  for (const failure of [false, true]) {
    const cut = barrier();
    const ui = harness(async path => path === 'status' ? status('complete') : cut.wait());
    const pending = ui.run("selectJob('A'); S.bundleAvailable=true; S.view='Transactions'; safe(render)");
    await cut.entered;
    ui.run("selectJob('B'); notice('Current run')");
    if (failure) cut.reject(Error('Previous job failed'));
    else cut.resolve({bundles: [sampleBundle('modbus_fc23_split')]});
    await pending;
    assert.equal(ui.roots.get('notice').textContent, 'Current run');
    assert.equal(ui.roots.get('inspector').textContent, '');
    assert.doesNotMatch(ui.roots.get('main').textContent, /read_start_address/);
  }
});

const configuredMap = {sha256: 'e'.repeat(64), capture_point: 'local'};

function mappedBundle(omitted, changes = {}) {
  const bundle = sampleBundle('modbus_fc23_split', omitted);
  const input = bundle.fields[1].reference;
  const reference = 'd'.repeat(64);
  bundle.bundle_sha256 = 'f'.repeat(64);
  bundle.references.push({
    sha256: reference, type: 'derived', kind: 'interpretation',
    inputs: [input, bundle.pairing.reference]
  });
  bundle.interpretations.push({
    status: 'interpreted', reason: 'map_selected', field_references: [input],
    reference, role: 'response', address: 43981, space: 'holding',
    name: 'pump_speed', value: '4660', unit: 'rpm', raw_bits: '0x1234',
    conversion: 'exact_rational', map_id: 'station', version: 'spring', response_version: null,
    matched_scope: 'local · interface 4 · VLAN 7', map_sha256: '9'.repeat(64),
    request_unix_ns: '1700000000003000001', response_unix_ns: '1700000000005000003',
    ...changes
  });
  return bundle;
}

test('register map requires opt-in per run and checks pin the selected file separately from the version', async () => {
  const requests = [];
  const checks = [];
  const ui = await transactionUI((omit, digest) => {
    requests.push([omit, digest]);
    return [digest ? mappedBundle(omit) : sampleBundle('modbus_fc23_split', omit)];
  }, args => {
    checks.push(args);
    return {results: [{
      reference: args.references[0], basis: 'stored_bundle', outcome: 'verified', reason: 'match'
    }]};
  }, false, configuredMap);
  const main = ui.roots.get('main');
  const inspector = ui.roots.get('inspector');
  const fields = () => walk(main).filter(n => n.className === 'tx-field').map(n => n.textContent);
  const wire = fields();
  assert.match(main.textContent, /Modbus register map · Off · local/);
  assert.doesNotMatch(main.textContent, /pump_speed/);
  await ui.click(ui.button('inspector', 'Check references'));
  assert.ok(!('register_map_sha256' in checks[0]));
  await ui.click(ui.find('Apply register map'));
  assert.deepEqual(fields(), wire);
  assert.match(main.textContent, /response · holding · 43981.*pump_speed.*4660 rpm/);
  await ui.click(ui.find('pump_speed'));
  assert.deepEqual(ui.marks(), [['6', '12'], ['7', '34']]);
  assert.match(inspector.textContent, /0x1234.*exact_rational.*station.*spring.*9{64}.*VLAN 7/);
  assert.match(inspector.textContent, /1700000000003000001.*1700000000005000003/);
  await ui.click(ui.button('inspector', 'Check references'));
  assert.equal(checks[1].register_map_sha256, configuredMap.sha256);
  assert.deepEqual(Array.from(checks[1].references), ['d'.repeat(64)]);
  assert.equal(checks[1].bundle_sha256, 'f'.repeat(64));
  await ui.click(ui.button('inspector', 'Input 1 · register_value'));
  assert.match(inspector.textContent, /response · 4660 · 0x1234/);
  assert.deepEqual(ui.marks(), [['6', '12'], ['7', '34']]);
  await ui.click(ui.find('Omit payload bytes'));
  await ui.click(ui.find('pump_speed'));
  assert.deepEqual(ui.marks(), [['6'], ['7']]);
  await ui.click(ui.find('Remove register map'));
  assert.deepEqual(fields(), wire);
  assert.doesNotMatch(main.textContent, /pump_speed/);
  await ui.click(ui.find('Apply register map'));
  await ui.run("selectJob('A'); render()");
  assert.doesNotMatch(main.textContent, /pump_speed/);
  assert.deepEqual(requests, [
    [false, undefined], [false, configuredMap.sha256], [true, configuredMap.sha256],
    [true, undefined], [true, configuredMap.sha256], [true, undefined]
  ]);
});

test('unavailable readings retain both versions, reason and underlying bytes without a scaled value', async () => {
  const ui = await transactionUI((omit, digest) => [digest ? mappedBundle(omit, {
    status: 'unavailable', reason: 'map_version_changed_within_transaction',
    value: null, conversion: null, response_version: 'summer'
  }) : sampleBundle('modbus_fc23_split')], undefined, false, configuredMap);
  await ui.click(ui.find('Apply register map'));
  const reading = ui.find('pump_speed');
  assert.match(reading.textContent, /map_version_changed_within_transaction.*unavailable/);
  assert.doesNotMatch(reading.textContent, /rpm|4660/);
  await ui.click(reading);
  assert.match(ui.roots.get('inspector').textContent, /spring.*Response versionsummer/);
  assert.deepEqual(ui.marks(), [['6', '12'], ['7', '34']]);
});

test('a stale map response or check cannot overwrite the unannotated run', async () => {
  for (const delay of ['bundles', 'check']) {
    const cut = barrier();
    const ui = await transactionUI((omit, digest) => {
      if (!digest) return [sampleBundle('modbus_fc23_split')];
      return delay === 'bundles' ? cut.wait() : [mappedBundle(omit)];
    }, () => cut.wait(), false, configuredMap);
    let pending = ui.click(ui.find('Apply register map'));
    if (delay === 'check') {
      await pending;
      await ui.click(ui.find('pump_speed'));
      pending = ui.click(ui.button('inspector', 'Check references'));
    }
    await cut.entered;
    await ui.click(ui.find('Remove register map'));
    if (delay === 'bundles') cut.resolve([mappedBundle(false)]);
    else cut.reject(Error('Old map'));
    await pending;
    assert.doesNotMatch(ui.roots.get('main').textContent, /pump_speed/);
    assert.deepEqual(ui.marks(), [['4', 'ab'], ['5', 'cd']]);
    assert.equal(ui.roots.get('notice').textContent, '');
  }
});

test('map values keep exact rational strings and register spaces without converting wire values', async () => {
  const exact = '18446744073709551615/7';
  const ui = await transactionUI((omit, digest) => [digest ? mappedBundle(omit, {
    value: exact, space: 'input', address: 0, raw_bits: 'ffffffffffffffff'
  }) : sampleBundle('modbus_fc23_split')], undefined, false, configuredMap);
  await ui.click(ui.find('Apply register map'));
  const row = ui.find('pump_speed');
  assert.match(row.textContent, /response · input · 0/);
  assert.ok(row.textContent.includes(exact + ' rpm'));
  await ui.click(row);
  assert.ok(ui.roots.get('inspector').textContent.includes(exact));
  assert.match(ui.find('register_value').textContent, /4660 · 0x1234/);
});

// Read the two source packets from the rotated fixtures at independent oracle
// offsets. The HTTP tests repeat the checks with the actual Rust bundle.
function workspaceSample(mode, snapshot = 'a'.repeat(64)) {
  const {root, target, field} = workspaceOracle(mode);
  const link = {snapshot, input: 'b'.repeat(64), session: target.identity};
  const packets = [];
  const references = field.spans.map(span => {
    const packet = target.packets.find(p => p.label === span.label);
    const {object, member, frame, record_offset, data_offset} = packet;
    const start = Number(record_offset) + data_offset;
    const source = readFileSync(new URL(member + '.pcap', root));
    packets.push({member, frame, hex: source.subarray(start, start + packet.captured_length).toString('hex')});
    return {type: 'span', sha256: span.bytes_sha256, object, member, frame, record_offset,
      length: span.length, packet_offset: span.packet_offset};
  });
  const witnesses = references.map(r => r.sha256);
  const reference = 'c'.repeat(64);
  references.push({type: 'derived', kind: 'field', sha256: reference, inputs: witnesses});
  const bundle = {
    bundle_sha256: 'd'.repeat(64), snapshot_sha256: snapshot, protocol: mode,
    flow: '1', transaction: '1', payload_bytes_omitted: false,
    references, packets, fields: [{...field, reference, witnesses, status: 'observed'}],
    observations: witnesses.map((id, offset) => ({direction: 0, offset, length: 1,
      status: 'observed', witnesses: [id]})),
    pairing: {status: 'paired', reason: 'matching_identifiers_not_causality', boundaries: []},
    interpretations: [], undecoded: []
  };
  return {snapshot, link, verification: 'record_verified', bundles: [bundle], boundaries: []};
}

test('investigation marks exactly the rotated FC23 address and DNP3 IIN bytes', async () => {
  for (const mode of ['modbus', 'dnp3']) await workspaceMarks(mode, workspaceSample(mode));
});

function workspacePage(data) {
  const {snapshot, link} = data;
  return {snapshot, next_cursor: null, pending: [], sessions: [
    {identity: link.session, input: link.input, link, members: [1, 2], frame_count: '7'}
  ]};
}

async function workspaceUI(data, hook = () => undefined) {
  const calls = [];
  const ui = harness(async (route, body, post) => {
    assert.equal(post, true);
    assert.ok(route.startsWith('workspace/'));
    const op = route.split('/')[1];
    const args = JSON.parse(JSON.stringify(body));
    calls.push([op, args]);
    const reply = hook(op, args);
    if (reply !== undefined) return reply;
    if (op === 'status') return {snapshot: data.snapshot, inputs: []};
    if (op === 'search-sessions') return indexedPage(data);
    if (op === 'query') return workspacePage(data);
    if (op === 'unassigned') return {snapshot: data.snapshot, rows: []};
    if (op === 'open') return data;
    throw Error('Unexpected operation ' + op);
  });
  ui.calls = calls;
  ui.action = name => ui.click(ui.button('main', name));
  ui.fill = (key, value) => {
    const input = walk(ui.roots.get('main')).find(n => n.attrs.id === 'ws-' + key);
    assert.ok(input, 'Missing control ' + key);
    input.value = value;
  };
  await ui.run("S.view='Investigator'; render()");
  return ui;
}

test('import keeps the current page pinned until refresh and paging keeps all filters', async () => {
  const data = workspaceSample('modbus');
  const {snapshot} = data;
  const later = 'e'.repeat(64);
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'query' && !args.cursor) return {...workspacePage(data), next_cursor: 'next'};
    if (op === 'import') return {snapshot, inputs: [{}]};
    if (op === 'refresh') {
      Object.assign(data, workspaceSample('modbus', later));
      return {snapshot: later};
    }
  });
  await ui.action('Exact capture scope');
  const time_ns = ['1700000000000000000', '1700000001000000000'];
  const tuple = ['192.0.2.1:41000', '192.0.2.2:502'];
  for (const [key, value] of Object.entries({
    interface: '7', transport: 'tcp', start: time_ns[0], end: time_ns[1], a: tuple[0], b: tuple[1]
  })) ui.fill(key, value);
  await ui.action('Search sessions');
  const scope = {section: 0, interface: 7, link_interface: null, vlans: [], tunnel_path: []};
  const query = {snapshot, time_ns, tuple, scope, transport: 'tcp'};
  assert.deepEqual(ui.calls.at(-1), ['query', query]);
  ui.fill('path', 'modbus/chain.json');
  ui.fill('gaps', '1');
  await ui.action('Import');
  assert.deepEqual(ui.calls.slice(-2), [
    ['import', {path: 'modbus/chain.json', gaps: [1]}], ['status', {}]
  ]);
  await ui.action('Next page');
  assert.deepEqual(ui.calls.at(-1), ['query', {...query, cursor: 'next'}]);
  await ui.action('Previous page');
  assert.deepEqual(ui.calls.at(-1), ['query', query]);
  const old = ui.button('main', 'Open session');
  await ui.action('Refresh snapshot');
  assert.deepEqual(ui.calls.slice(-3), [
    ['refresh', {}], ['query', {...query, snapshot: later}], ['unassigned', {snapshot: later}]
  ]);
  const before = ui.calls.length;
  await ui.click(old);
  assert.equal(ui.calls.length, before);
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('workspace checks use the selected link and never a job or another snapshot', async () => {
  const data = workspaceSample('dnp3');
  const {snapshot, link, bundles} = data;
  const ref = bundles[0].fields[0].reference;
  let wrong = false;
  const ui = await workspaceUI(data, op => {
    if (op === 'evidence') return {snapshot: wrong ? 'e'.repeat(64) : snapshot,
      results: [{reference: ref, basis: 'stored_bundle', outcome: 'verified', reason: 'same_bytes'}]};
  });
  await ui.action('Open session');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link}]);
  const check = ui.button('inspector', 'Check references');
  await ui.click(check);
  assert.deepEqual(ui.calls.at(-1), ['evidence', {
    snapshot, link, bundle_sha256: bundles[0].bundle_sha256, references: [ref], bases: ['stored_bundle']
  }]);
  const inspector = ui.roots.get('inspector');
  assert.match(inspector.textContent, /stored_bundleverified.*same_bytes/);
  wrong = true;
  await ui.click(check);
  assert.match(inspector.textContent, /snapshot_mismatch/);
  assert.doesNotMatch(inspector.textContent, /same_bytes/);
});

test('a search row opens only its own transaction, checked under its replay key', async () => {
  const analysis_key = '4'.repeat(64);
  for (const wrong of [null, 'part', 'key', 'replay', 'bundle', 'session']) {
    const data = workspaceSample('modbus');
    const {snapshot, link} = data;
    if (wrong === 'part') link.part = {first: '40001', last: '60000'};
    const [bundle] = data.bundles;
    bundle.snapshot_sha256 = wrong === 'replay' ? snapshot : analysis_key;
    const [reading] = mappedBundle(false).interpretations;
    const field = bundle.fields[0].reference;
    bundle.interpretations.push({...reading, field_references: [field]});
    bundle.references.push({type: 'derived', kind: 'interpretation', sha256: reading.reference, inputs: [field]});
    const hit = {id: '5'.repeat(64), analysis_key, bundle_sha256: bundle.bundle_sha256, session: link.session,
      ...link.part && {part: link.part},
      server: {address: '192.0.2.2', port: 502}, unit_id: 1, source_function: 3, operation: 'read',
      space: 'holding_register', address: 1, value: 2, outcome: 'answered', exception_code: null,
      request_time_ns: '0', response_time_ns: '0'};
    const ui = await workspaceUI(data, op => {
      if (op === 'search-transactions') {
        return {snapshot, rows: [hit], maps: [], next_cursor: null, exhausted: [], reasons: [], missing_members: [], no_reply: [],
          counts: {candidates: 1, evaluated: 1, matched: 1, pending: 0, unavailable: 0, stale_excluded: 0,
            evaluated_with_undecoded_regions: 0, unknown_predicate: 0}};
      }
      if (op === 'open-job') {
        return {snapshot, key: wrong === 'key' ? snapshot : analysis_key, verification: 'record_verified',
          link: wrong === 'session' ? {...link, session: snapshot} : link,
          bundles: [wrong === 'bundle' ? {...bundle, bundle_sha256: snapshot} : bundle]};
      }
      if (op === 'evidence') return {snapshot, results: []};
      if (op === 'open') return {...data, bundles: [{...bundle, snapshot_sha256: snapshot}]};
    });
    await ui.action('Search');
    await ui.action('Show evidence');
    // With the session and the part, the workspace can make a removed result again.
    assert.deepEqual(ui.calls.at(-1), ['open-job', {snapshot, key: analysis_key, session: link.session,
      ...link.part && {part: link.part}, bundle_sha256: bundle.bundle_sha256}]);
    if (wrong && !link.part) {
      assert.match(ui.roots.get('main').textContent, /snapshot_mismatch/);
      continue;
    }
    assert.match(ui.roots.get('main').textContent, /pump_speed.*4660 rpm/);
    await ui.click(ui.button('inspector', 'Check references'));
    assert.equal(ui.calls.at(-1)[1].analysis_key, analysis_key);
    await ui.action(link.part ? 'Open this part of the session' : 'Open the whole session');
    assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link}]);
    assert.equal(/Packets of this session40001 to 60000/.test(ui.roots.get('main').textContent), !!link.part);
  }
});

test('a session too long to show opens in parts', async () => {
  const data = workspaceSample('modbus');
  const {snapshot, link} = data;
  const long = Error('limit_exceeded');
  const one = n => ({link: {...link, part: {first: String(100 * n + 1), last: String(100 * n + 100), later: 'none'}},
    first_timestamp_ns: n === 1 ? null : `${1700000000 + n}000000000`, last_timestamp_ns: `${1700000001 + n}000000000`});
  const page = (offset, count, rest = {}) => ({snapshot, link, packets: '20200', reason: null, total: 202, offset,
    next_offset: offset + count < 202 ? offset + count : null, parts: Array.from({length: count}, (_, n) => one(offset + n)), ...rest});
  let parts = ({offset = 0}) => page(offset, Math.min(100, 202 - offset));
  let whole = () => { throw long; };
  const ui = await workspaceUI(data, (op, args) => op === 'session-parts' ? parts(args)
    : op === 'open' ? args.link.part ? ui.opens?.() ?? {...data, link: args.link} : whole() : undefined);
  const main = () => ui.roots.get('main').textContent;
  const has = name => walk(ui.roots.get('main')).some(n => n.tag === 'button' && n.textContent === name);
  await ui.action('Open session');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link}]);
  assert.match(main(), /202 parts.*20200 packets and is too long.*1 to 100 of 202/);
  assert.match(main(), /2023-11-14 22:13:20 UTC – 2023-11-14 22:13:21 UTCPackets 1 to 100Open partunknown – /);
  assert.equal(has('Earlier parts'), false);
  await ui.action('Later parts');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, offset: 100}]);
  assert.match(main(), /101 to 200 of 202/);
  await ui.action('Later parts');
  assert.match(main(), /201 to 202 of 202/);
  assert.equal(has('Later parts'), false);
  await ui.action('Open part');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link: one(200).link}]);
  assert.match(main(), /Packets of this session20001 to 20100/);
  // Back to the page where it was.
  await ui.action('Parts of the session');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, offset: 200}]);
  await ui.action('Earlier parts');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, offset: 100}]);
  parts = () => page(202, 0);
  ui.fill('parts-time', '2023-11-15');
  await ui.action('Show parts');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, from_ns: '1700006400000000000'}]);
  assert.match(main(), /nothing at that time or later/);
  ui.fill('parts-time', '');
  await ui.action('Show parts');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link}]);

  for (const [answer, expected] of [
    [() => page(0, 0, {total: 0, reason: 'no_protocol_sign', next_offset: null}), /limit_exceeded.*no sign of Modbus, DNP3 or IEC 104/],
    [() => page(0, 0, {total: 0, reason: 'not_tcp', next_offset: null}), /limit_exceeded.*Only TCP/],
    [() => page(0, 1, {total: 1, next_offset: null}), /limit_exceeded.*cannot be divided/],
    [() => { throw Error('native_timeout'); }, /limit_exceeded.*native_timeout/],
    [() => ({...page(0, 2), link: {...link, session: snapshot}}), /limit_exceeded.*snapshot_mismatch/],
    [() => ({...page(0, 2), parts: [{...one(0), link: {...link, session: snapshot}}]}), /limit_exceeded.*snapshot_mismatch/]
  ]) {
    parts = answer;
    await ui.action('Open session');
    assert.match(main(), expected);
  }
  // A part that does not open is not divided again, and an answer that comes too late shows nothing.
  parts = () => page(0, 2);
  await ui.action('Open session');
  ui.opens = () => { throw long; };
  await ui.action('Open part');
  assert.equal(ui.calls.at(-1)[0], 'open');
  assert.match(main(), /limit_exceeded/);
  ui.opens = null;
  await ui.action('Parts of the session');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, offset: 0}]);
  const listing = parts;
  parts = () => { throw Error('workspace_busy'); };
  await ui.action('Later parts');
  assert.match(main(), /workspace_busy/);
  parts = listing;
  await ui.action('Try again');
  assert.deepEqual(ui.calls.at(-1), ['session-parts', {snapshot, link, offset: 2}]);
  assert.match(main(), /1 to 2 of 202/);
  // The search that found the session goes on to the case.
  await ui.action('Open part');
  await ui.action('Show what would be saved');
  assert.equal(ui.calls.at(-1)[1].selections[0].query.operation, 'search-sessions');
  const cut = barrier();
  parts = () => cut.wait();
  const pending = ui.action('Open session');
  await cut.entered;
  const replacement = ui.action('Search sessions');
  cut.resolve(page(0, 2));
  await Promise.all([pending, replacement]);
  assert.doesNotMatch(main(), /Parts of the session/);
  whole = () => { throw Error('workspace_busy'); };
  await ui.action('Open session');
  assert.equal(ui.calls.at(-1)[0], 'open');
  assert.match(main(), /workspace_busy/);
});

test('the packets of a session are listed in pages, and each shows its bytes', async () => {
  const data = workspaceSample('modbus');
  const {snapshot, link} = data;
  const one = (n, rest = {}) => ({packet: n, member: 3, frame: String(n + 10), record_sha256: String(n).padStart(64, '0'),
    timestamp_ns: `${1700000000 + n}500000000`, captured_bytes: 60, original_bytes: 60, data_hex: '',
    source: {address: '192.0.2.1', port: 41000}, destination: {address: '2001:db8::2', port: 443},
    ip_protocol: 6, fragment: false, transport: 'tcp', payload_bytes: 1448, tcp: {sequence: 7, acknowledgement: 9, flags: 0x12}, ...rest});
  const page = (offset, rows, rest = {}) => ({snapshot, link, verification: 'record_verified', total: 20202, offset,
    next_offset: offset + rows.length < 20202 ? offset + rows.length : null, packets: rows, ...rest});
  const many = (offset, shown) => page(offset, Array.from({length: shown}, (_, n) => one(offset + n)));
  let packets = ({offset = 0}) => many(offset, Math.min(100, 20202 - offset));
  const ui = await workspaceUI(data, (op, args) => op === 'session-packets' ? packets(args)
    : op === 'open' ? {...data, link: args.link, bundles: [], transactions: []} : undefined);
  const main = () => ui.roots.get('main').textContent;
  const has = name => walk(ui.roots.get('main')).some(n => n.tag === 'button' && n.textContent === name);
  // Also of one without anything that is decoded.
  await ui.action('Open session');
  assert.match(main(), /No supported transaction evidence/);
  await ui.action('Packets of the session');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link}]);
  assert.match(main(), /20,202 packets.*1 to 100 of 20202/);
  assert.match(main(), new RegExp('2023-11-14 22:13:20.5 UTC192.0.2.1:41000 → \\[2001:db8::2\\]:443' +
    'TCP · SYN, ACK · 1,448 bytes of data · sequence 7Packet 1 · Member 3 · Frame 10Show bytes'));
  assert.equal(has('Earlier packets'), false);
  await ui.action('Later packets');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link, offset: 100}]);
  assert.match(main(), /101 to 200 of 20202/);
  await ui.action('Earlier packets');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link, offset: 0}]);
  packets = () => many(20150, 52);
  ui.fill('packets-time', '2023-11-15');
  await ui.action('Show packets');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link, from_ns: '1700006400000000000'}]);
  assert.match(main(), /20151 to 20202 of 20202/);
  assert.equal(has('Later packets'), false);

  // The bytes of one packet, and not those of another.
  const hex = Array.from({length: 18}, (_, n) => (n + 0x30).toString(16)).join('');
  packets = ({packet}) => packet === undefined ? page(0, [one(4)]) : page(packet, [one(packet, {data_hex: hex})]);
  await ui.action('Earlier packets');
  await ui.action('Show bytes');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link, packet: 4}]);
  assert.ok(main().includes('00000000  30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f  0123456789:;<=>?\n' +
    '00000010  40 41' + ' '.repeat(44) + '@A'), main());
  assert.match(main(), /42 more bytes are not shown/);
  const asked = ui.calls.length;
  await ui.action('Hide bytes');
  assert.doesNotMatch(main(), /00000010/);
  assert.equal(ui.calls.length, asked);
  // Two clicks ask once, and the bytes stay hidden afterwards.
  const [answer, slow] = [packets, barrier()];
  packets = args => args.packet === undefined ? answer(args) : slow.wait();
  const clicks = [ui.action('Show bytes'), ui.action('Show bytes')];
  await slow.entered;
  slow.resolve(answer({packet: 4}));
  await Promise.all(clicks);
  assert.equal(ui.calls.length, asked + 1);
  await ui.action('Hide bytes');
  assert.doesNotMatch(main(), /00000010/);
  packets = ({packet}) => page(packet, [one(packet, {record_sha256: 'f'.repeat(64), data_hex: hex})]);
  await ui.action('Show bytes');
  assert.doesNotMatch(main(), /00000010/);
  assert.match(ui.roots.get('notice').textContent, /identity_mismatch/);

  // What a packet does not say is left out.
  packets = () => page(0, [
    one(0, {transport: 'udp', tcp: null, member: 0, original_bytes: 1500, payload_bytes: 8}),
    one(1, {ip_protocol: null, transport: null, tcp: null, payload_bytes: null, source: null, destination: null, timestamp_ns: null}),
    ...[[1, false], [99, false], [17, true]].map(([ip_protocol, fragment]) =>
      one(1, {ip_protocol, fragment, transport: null, tcp: null, payload_bytes: null})),
    one(2, {tcp: {sequence: 1, acknowledgement: 0, flags: 0}, payload_bytes: 0})
  ], {total: 3, next_offset: null});
  await ui.action('Transactions of the session');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link}]);
  await ui.action('Packets of the session');
  assert.match(main(), /UDP · 8 bytes of data · captured 60 of 1,500 bytesPacket 1 · Frame 10/);
  assert.match(main(), /Time unknownNot an IP packet that can be readPacket 2/);
  assert.match(main(), /:443ICMPPacket.*:443IP protocol 99Packet.*:443part of a larger IP packetPacket/);
  assert.match(main(), /TCP · no flags · 0 bytes of data · sequence 1Packet 3/);
  packets = () => page(3, [], {total: 3, next_offset: null});
  await ui.action('Show packets');
  assert.deepEqual(ui.calls.at(-1), ['session-packets', {snapshot, link}]);
  assert.match(main(), /no packet at that time or later/);

  // An error, or an answer about something else, leaves a way on.
  for (const [answer, expected] of [
    [() => { throw Error('workspace_busy'); }, /workspace_busy/],
    [() => ({...many(0, 1), link: {...link, session: snapshot}}), /snapshot_mismatch/],
    [() => ({...many(0, 1), verification: 'none'}), /Unexpected verification/]
  ]) {
    packets = answer;
    await ui.action(has('Try again') ? 'Try again' : 'Show packets');
    assert.match(main(), expected);
    assert.equal(has('Transactions of the session'), true);
  }
});

test('the packets of a part begin with its first one, and a session that has no parts shows them too', async () => {
  const data = workspaceSample('modbus');
  const {snapshot, link} = data;
  const part = {first: '101', last: '200'};
  const none = {snapshot, link, verification: 'record_verified', total: 202, offset: 0, next_offset: null, packets: []};
  let parts = [{link: {...link, part}, first_timestamp_ns: '1', last_timestamp_ns: '2'}];
  let fails = false;
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'session-packets') return none;
    if (op === 'session-parts') {
      if (fails) throw Error('native_timeout');
      return {snapshot, link, packets: '202', reason: 'not_tcp', total: 2 * parts.length, offset: 0, next_offset: null, parts};
    }
    if (op === 'open' && !args.link.part) throw Error('limit_exceeded');
    if (op === 'open') return {...data, link: args.link};
  });
  const last = () => ui.calls.at(-1);
  await ui.action('Open session');
  await ui.action('Open part');
  await ui.action('Packets of the session');
  assert.deepEqual(last(), ['session-packets', {snapshot, link, offset: 100}]);
  await ui.action('Transactions of this part');
  assert.deepEqual(last(), ['open', {snapshot, link: {...link, part}}]);
  await ui.action('Parts of the session');
  await ui.action('Packets of the session');
  assert.deepEqual(last(), ['session-packets', {snapshot, link}]);
  await ui.action('Transactions of the session');
  assert.equal(last()[0], 'session-parts');
  parts = [];
  for (fails of [false, true]) {
    await ui.action('Open session');
    assert.equal(last()[0], 'session-parts');
    await ui.action('Packets of the session');
    assert.deepEqual(last(), ['session-packets', {snapshot, link}]);
  }
});

test('a busy session is shown in pages of transactions', async () => {
  const data = workspaceSample('modbus');
  const {snapshot, link, bundles: [bundle]} = data;
  const pages = {0: [2, 2], 2: [1, 3], 3: [1, null]};
  const ui = await workspaceUI(data, (op, {offset = 0}) => {
    if (op !== 'open') return;
    const [shown, next_offset] = pages[offset];
    return {...data, bundles: Array(shown).fill(bundle), transactions: Array(4).fill({}), next_offset};
  });
  const main = () => ui.roots.get('main').textContent;
  const has = name => walk(ui.roots.get('main')).some(n => n.tag === 'button' && n.textContent === name);
  await ui.action('Open session');
  assert.match(main(), /Transactions 1 to 2 of 4/);
  assert.equal(has('Earlier transactions'), false);
  await ui.action('Later transactions');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link, offset: 2}]);
  assert.match(main(), /Transactions 3 to 3 of 4/);
  await ui.action('Later transactions');
  assert.match(main(), /Transactions 4 to 4 of 4/);
  assert.equal(has('Later transactions'), false);
  await ui.action('Earlier transactions');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link, offset: 2}]);
  await ui.action('Earlier transactions');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot, link}]);
});

test('naming a device moves the page to the snapshot that holds the name', async () => {
  const data = workspaceSample('modbus');
  const next = 'e'.repeat(64);
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'endpoints') {
      return {snapshot: args.snapshot, total: 1, annotations: null, endpoints: [{endpoint: '1'.repeat(64),
        address: '192.0.2.2', capture_point: 'tap', sessions: 1, services: [],
        scope: {section: 0, interface: 0, link_interface: null, vlans: [], tunnel_path: []}}]};
    }
    if (op === 'annotate') {
      Object.assign(data, workspaceSample('modbus', next));
      return {snapshot: next};
    }
  });
  await ui.action('List devices');
  walk(ui.roots.get('main')).find(n => n.tag === 'label' && n.textContent === 'Name').children.at(-1).value = 'PLC-1';
  await ui.action('Save name');
  assert.ok(ui.roots.get('main').textContent.includes(next));
  assert.equal(ui.calls.find(([op]) => op === 'annotate')[1].labels[0].name, 'PLC-1');
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('incomplete coverage shows pending inputs, unassigned frames and undecoded bytes', async () => {
  const data = workspaceSample('modbus');
  const bundle = data.bundles[0];
  bundle.fields = [];
  bundle.undecoded = [{direction: 0, reason: 'chain_gap', ranges: [0]}];
  data.boundaries = [{reason: 'chain_gap', missing_length: 'unknown'}];
  const ui = await workspaceUI(data, op => {
    if (op === 'query') return {...workspacePage(data), pending: ['other input']};
    if (op === 'unassigned') return {snapshot: data.snapshot, rows: [
      {member: 2, frame: '18', reason: 'fragment_set_open_at_member_end'}
    ]};
  });
  await ui.action('Exact capture scope');
  await ui.action('Open session');
  const text = ui.roots.get('main').textContent;
  assert.match(text, /Pending projections.*other input/s);
  assert.match(text, /Undecoded.*chain_gap.*No decoded fields/s);
  assert.match(text, /Member 2 · Frame 18 · fragment_set_open_at_member_end/);
  assert.doesNotMatch(text, /read_start_zero_based/);
});

test('an import can be cancelled and its typed recovery action stays visible', async () => {
  const cut = barrier();
  const ui = await workspaceUI({snapshot: null}, op => {
    if (op === 'import') return cut.wait();
    if (op === 'cancel') return {};
  });
  ui.fill('path', 'captures/chain.json');
  const pending = ui.action('Import');
  await cut.entered;
  await ui.action('Cancel import');
  assert.deepEqual(ui.calls.at(-1), ['cancel', {}]);
  cut.reject(Object.assign(Error('import_cancelled'), {artifact: 'member 1', action: 'retry_import'}));
  await pending;
  assert.match(ui.roots.get('main').textContent, /import_cancelled · member 1 · retry_import/);
  assert.equal(ui.button('main', 'Search sessions').disabled, true);
});

test('a superseded workspace session cannot repaint the inspector or leak stale errors', async () => {
  for (const outcome of ['success', 'failure']) {
    const data = workspaceSample('modbus');
    const cut = barrier();
    const ui = await workspaceUI(data, op => op === 'open' ? cut.wait() : undefined);
    const pending = ui.action('Open session');
    await cut.entered;
    const replacement = ui.action('Search sessions');
    if (outcome === 'success') cut.resolve(data);
    else cut.reject(Error('stale operation'));
    await Promise.all([pending, replacement]);
    assert.doesNotMatch(ui.roots.get('main').textContent, /stale operation|Decoded values/);
    assert.equal(walk(ui.roots.get('inspector')).filter(n => n.tag === 'mark').length, 0);
    assert.equal(ui.roots.get('notice').textContent, '');
  }
});

test('mixed snapshot links and bundle digests are refused before showing evidence', async () => {
  const wrong = 'f'.repeat(64);
  for (const part of ['row', 'reply', 'bundle']) {
    const data = workspaceSample('dnp3');
    const ui = await workspaceUI(data, op => {
      if (part === 'row' && op === 'search-sessions') {
        const page = indexedPage(data);
        page.rows[0].link = {...data.link, snapshot: wrong};
        return page;
      }
      if (part === 'reply' && op === 'open') return {...data, snapshot: wrong};
      if (part === 'bundle' && op === 'open') {
        data.bundles[0].snapshot_sha256 = wrong;
        return data;
      }
    });
    if (part !== 'row') await ui.action('Open session');
    assert.match(ui.roots.get('main').textContent, /snapshot_mismatch/);
    assert.equal(walk(ui.roots.get('inspector')).filter(n => n.tag === 'mark').length, 0);
  }
});

// A quality cursor identifies the entry and exact set of committed replays.
function qualitySample(data, args) {
  const {snapshot, link: {input, session}} = data;
  const member = {member: 1, receipt_sha256: '5'.repeat(64), status: 'committed',
    source: {packets: 7, bytes: 524}};
  const receipt = {
    key: '6'.repeat(64), bin_ns: args.bin_ns, bins: 2, scopes: 6,
    pass_cost: {records_visited: 7, bytes_read: 112},
    totals: {packets: 7, assigned: 6, unassigned: 1, unknown_time: 1,
      source_bytes: 524, packet_record_bytes: 500, non_packet_record_bytes: 24},
    members: [member, {member: 2, status: 'gap', receipt_sha256: '7'.repeat(64)}]
  };
  const replay = {replayed: 1, partly_replayed: 1, not_replayed: 1, key: '8'.repeat(64), manifests_sha256: '9'.repeat(64)};
  const first = {scope: 'session', session, metric: 'stream.conflict', reason: 'conflicting_capture_bytes',
    count: 1, additive: false, quantity: 'exact', bin_start_ns: 'unknown_time',
    links: [{member: 1, frame: '4', session, reference: 'c'.repeat(64), analysis_key: 'd'.repeat(64)}]};
  const gap = {scope: 'member', member: 2, reason: 'chain_gap', metric: 'boundary', count: 1,
    quantity: 'extent_unknown', kind: 'reconstruction-limiting', links: [{member: 2}], additive: false};
  const assigned = {scope: 'capture_point', metric: 'disposition', reason: 'assigned',
    count: 6, additive: true, quantity: 'exact', links: Array.from({length: 6}, (_, i) =>
      ({member: 1, session, frame: String(i + 1)}))};
  const last = {...first, reason: 'not_replayed', quantity: 'extent_unknown', count: 'unknown',
    session: 'e'.repeat(64), links: [{session: 'e'.repeat(64)}]};
  return {schema: 'pcap-evidence.quality-view.v1', snapshot, input, view_sha256: 'f'.repeat(64),
    entry: {capture_point: 'Lab', header_sha256: '0'.repeat(64), revision: '2'},
    receipt, replay, total_rows: 26, provider_counters: 'unavailable',
    rows: args.cursor ? [last] : [first, gap, assigned, ...Array(22).fill(first)],
    next_cursor: args.cursor ? null : {view: '1'.repeat(64), offset: 25}};
}

async function qualityUI(data, respond) {
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'status') return {snapshot: data.snapshot,
      inputs: [{input: data.link.input, capture_point: 'Lab'}]};
    if (op === 'quality') return respond(args);
  });
  ui.quality = () => walk(ui.roots.get('main')).find(n => n.attrs.id === 'ws-quality').textContent;
  ui.choose = (key, value) => {
    ui.fill('quality-' + key, value);
    const control = walk(ui.roots.get('main')).find(n => n.attrs.id === 'ws-quality-' + key);
    for (const change of control.events.get('change')) change();
  };
  return ui;
}

test('quality is opt-in, keeps unknown extents separate and pages exact evidence links', async () => {
  const data = workspaceSample('modbus');
  const ui = await qualityUI(data, args => qualitySample(data, args));
  assert.ok(!ui.calls.some(([op]) => op === 'quality'));
  await ui.action('Show quality');
  const args = {snapshot: data.snapshot, input: data.link.input, page_size: 25};
  assert.deepEqual(ui.calls.at(-1), ['quality', args]);
  const text = ui.quality();
  for (const label of ['Chain · Revision 2', 'Missing members · 2 · Packet counts unknown',
    'Unknown time', 'Member 1 · Frame 4', 'chain_gap', 'Unknown extent', 'reconstruction-limiting',
    'Additive within scope', 'Non-additive', 'Provider drop counters are unavailable',
    '1 in part · 1 not replayed', 'Rows 1–25 of 26', '7 records · 112 bytes read', 'c'.repeat(64)]) assert.ok(text.includes(label), label);
  assert.ok(text.includes('Member 1 · Frame 5'));
  assert.ok(!text.includes('Member 1 · Frame 6'));
  await ui.action('Next →');
  assert.match(ui.quality(), /Member 1 · Frame 6/);
  await ui.action('Inspect session');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot: data.snapshot, link: data.link}]);
  const previous = ui.button('main', 'Inspect session');
  await ui.action('Next quality page');
  assert.deepEqual(ui.calls.at(-1), ['quality', {...args, cursor: {view: '1'.repeat(64), offset: 25}}]);
  assert.match(ui.quality(), /Rows 26–26 of 26.*Unknownnot_replayed/);
  const before = ui.calls.length;
  await ui.click(previous);
  assert.equal(ui.calls.length, before);
  await ui.action('Previous quality page');
  assert.deepEqual(ui.calls.at(-1), ['quality', args]);
  ui.choose('width', '1000000');
  ui.choose('stream', '1');
  assert.doesNotMatch(ui.quality(), /chain_gap/);
  await ui.action('Show quality');
  assert.deepEqual(ui.calls.at(-1), ['quality', {...args, bin_ns: 1000000, active_flows: 1}]);
});

test('a capture too large for the quality view can still be searched', async () => {
  const ui = await qualityUI(workspaceSample('modbus'), () => { throw Error('quality_limit'); });
  await ui.action('Show quality');
  assert.match(ui.quality(), /quality_limit.*too many connections or packets.*still search this one/);
});

test('live member counters distinguish zero, unknown and large decimal values', async () => {
  const data = workspaceSample('modbus');
  const ui = await qualityUI(data, args => {
    const page = qualitySample(data, args);
    page.entry.header_sha256 = null;
    const live = {provider: 'dumpcap', section: 0, interface: 0, counter_status: 'reported',
      receipt_sha256: 'a'.repeat(64), last_event_sha256: 'b'.repeat(64),
      statistics: {statistics_record_offset: '268', isb_ifrecv: '18446744073709551615',
        isb_ifdrop: '0', isb_osdrop: null, isb_filteraccept: null, isb_usrdeliv: null}};
    page.receipt.members = [{...page.receipt.members[0], member: 0, live}];
    return page;
  });
  await ui.action('Show quality');
  for (const label of ['Provider counters · dumpcap · Section 0 · Interface 0 · reported',
    'Interface drops · 0 · OS drops · Unknown', '18446744073709551615', 'a'.repeat(64),
    'b'.repeat(64), 'Zero drops cannot prove complete capture']) assert.ok(ui.quality().includes(label), label);
  assert.doesNotMatch(ui.quality(), /Provider drop counters are unavailable/);
});

test('dense quality rows page once per click and recover from a failed read', async () => {
  const data = workspaceSample('modbus');
  let wait;
  const ui = await qualityUI(data, args => {
    if (wait) return wait.wait();
    const page = qualitySample(data, args);
    const assigned = page.rows[2];
    const start = args.link_page?.offset ?? 0;
    const links = Array.from({length: 56}, (_, i) => ({member: 1, frame: String(i + 1)}));
    page.rows = [{...assigned, count: links.length, links: links.slice(start, start + (args.limits?.links ?? 4)),
      link_offset: start, link_row: 2, link_count: links.length}];
    return page;
  });
  await ui.action('Show quality');
  assert.doesNotMatch(ui.quality(), /Frame 5/);
  await ui.action('More links');
  assert.deepEqual(ui.calls.at(-1)[1].link_page, {view_sha256: 'f'.repeat(64), row: 2, offset: 4});
  assert.match(ui.quality(), /Frame 5/);
  wait = barrier();
  const pending = ui.action('More links');
  await wait.entered;
  for (const label of ['More links', 'Previous links']) assert.equal(ui.button('main', label).disabled, true);
  wait.reject(Error('Read interrupted'));
  await pending;
  assert.match(ui.quality(), /Read interrupted/);
  for (const label of ['More links', 'Previous links']) assert.equal(ui.button('main', label).disabled, false);
  wait = null;
  await ui.action('More links');
  assert.match(ui.quality(), /Frame 56/);
  assert.doesNotMatch(ui.quality(), /Read interrupted/);
  await ui.action('Previous links');
  assert.match(ui.quality(), /Frame 5/);
  const before = ui.calls.length;
  await ui.action('Previous links');
  assert.equal(ui.calls.length, before);
  assert.match(ui.quality(), /Frame 1/);
  assert.doesNotMatch(ui.quality(), /Frame 5/);
});

test('quality rejects changed pages or input and drops stale responses and errors', async () => {
  const data = workspaceSample('modbus');
  let mode = 'normal';
  let wait;
  const ui = await qualityUI(data, args => {
    if (wait) return wait.wait();
    const page = qualitySample(data, args);
    if (mode === 'wrong-input') page.input = '0'.repeat(64);
    if (args.cursor) page.view_sha256 = '1'.repeat(64);
    return page;
  });
  await ui.action('Show quality');
  await ui.action('Next quality page');
  assert.match(ui.quality(), /quality_view_changed/);
  assert.doesNotMatch(ui.quality(), /not_replayed|chain_gap/);
  mode = 'wrong-input';
  await ui.action('Show quality');
  assert.match(ui.quality(), /snapshot_mismatch/);
  assert.doesNotMatch(ui.quality(), /chain_gap/);
  for (const error of [false, true]) {
    wait = barrier();
    const pending = ui.action('Show quality');
    await wait.entered;
    ui.choose('stream', error ? '' : '1');
    if (error) wait.reject(Error('Superseded quality failure'));
    else wait.resolve(qualitySample(data, {bin_ns: 1000000000}));
    await pending;
    assert.doesNotMatch(ui.quality(), /chain_gap|Superseded|Checking capture coverage/);
    assert.equal(ui.roots.get('notice').textContent, '');
  }
});

test('quality labels standalone captures and keeps typed limits visible', async () => {
  const data = workspaceSample('modbus');
  const ui = await qualityUI(data, args => {
    if (args.page_size > 1) throw Object.assign(Error('quality_limit'), {artifact: 'links', action: 'reduce_input'});
    const page = qualitySample(data, args);
    page.entry = {capture_point: {key: 'single.pcap', version: 'v1'}, header_sha256: null};
    page.receipt.members = [{...page.receipt.members[0], member: 0}];
    page.total_rows = 1;
    page.next_cursor = null;
    page.rows = [{scope: 'member', member: 0, metric: 'frame', reason: 'snaplen_truncated_packet',
      count: 1, quantity: 'exact', additive: false, links: [{member: 0, frame: '1', cut_bytes: 8}]}];
    return page;
  });
  await ui.action('Show quality');
  assert.match(ui.quality(), /quality_limit · links · reduce_input/);
  assert.doesNotMatch(ui.quality(), /Observed packets/);
  ui.choose('size', '1');
  await ui.action('Show quality');
  assert.match(ui.quality(), /single.pcap · v1Single capture/);
  assert.match(ui.quality(), /Single capture · Frame 1 · 8 bytes cut/);
  assert.doesNotMatch(ui.quality(), /Member 0|quality_limit|Missing members/);
});
import './timeline.test.mjs';

test('an export says how many connections have no rows or lack some', async () => {
  const data = workspaceSample('modbus');
  const written = {snapshot: data.snapshot, file: 'x.ndjson', row_count: 0, sha256: 'a'.repeat(64)};
  for (const [pending_modbus, incomplete, partial] of [[3, 0, 0], [0, 2, 0], [0, 0, 1], [0, 0, 0]]) {
    const ui = await workspaceUI(data, op => {
      if (op === 'evidence-export') return {...written, decoding: {pending_modbus, incomplete, partial}};
    });
    await ui.action('Export snapshot evidence');
    const text = ui.roots.get('main').textContent;
    assert.equal(/Modbus connections not decoded/.test(text), pending_modbus > 0);
    assert.equal(/Connections with lost or unknown bytes/.test(text), incomplete > 0);
    assert.equal(/Connections decoded in part/.test(text), partial > 0);
    assert.equal(ui.calls.at(-1)[1].time_ns, undefined);
  }
});

test('an export, a saved one and a checked link name what nobody has read', async () => {
  const data = workspaceSample('modbus');
  const unread = {unchecked_inputs: [{input: 'e'.repeat(64), capture_point: 'line-5', unchecked: 2}]};
  const answer = {snapshot: data.snapshot, row_count: 0, rows: [], sha256: 'a'.repeat(64), decoding: null, ...unread};
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'import-observations') return observedPage(data);
    if (op === 'evidence-export' || op === 'read-evidence-export') return answer;
    if (op === 'resolve-evidence-link') {
      return {snapshot: data.snapshot, link: args.link, session: {identity: args.link.session}, export: {}, ...unread};
    }
  });
  const main = ui.roots.get('main');
  const said = () => main.textContent.split('line-5: 2 files not checked yet').length - 1;
  await ui.action('Export snapshot evidence');
  assert.equal(said(), 1);
  await ui.action('Read saved export');
  assert.equal(said(), 1);
  await ui.action('Import observations');
  await ui.action('Check candidate');
  assert.equal(said(), 2, main.textContent);
});

test('an export takes a period in UTC', async () => {
  const data = workspaceSample('modbus');
  const written = {snapshot: data.snapshot, file: 'x.ndjson', row_count: 0, sha256: 'a'.repeat(64), decoding: null};
  const ui = await workspaceUI(data, op => op === 'evidence-export' ? written : undefined);
  ui.fill('evidence-from', '2023-11-14 22:13:20');
  ui.fill('evidence-until', '2023-11-14 22:13:21');
  await ui.action('Export snapshot evidence');
  assert.deepEqual(ui.calls.at(-1)[1].time_ns, ['1700000000000000000', '1700000001000000000']);
  ui.fill('evidence-until', '2023-11-14 22:13:19');
  const before = ui.calls.length;
  await ui.action('Export snapshot evidence');
  assert.equal(ui.calls.length, before);
  assert.match(ui.roots.get('main').textContent, /end time must be after the start time/);
});

test('a queued import cannot cancel a running export or receive its late cancellation', async () => {
  const data = workspaceSample('modbus');
  const writing = barrier();
  const cancelling = barrier();
  const ui = await workspaceUI(data, op => {
    if (op === 'evidence-export') return writing.wait();
    if (op === 'cancel') return cancelling.wait();
    if (op === 'import') return {};
  });
  const main = ui.roots.get('main');
  const writingRequest = ui.action('Export snapshot evidence');
  await writing.entered;
  ui.fill('path', 'sample.pcap');
  ui.fill('point', 'relay');
  const next = ui.action('Import');
  await ui.action('Cancel import');
  assert.equal(ui.calls.at(-1)[0], 'evidence-export');
  const cancel = walk(main).find(n => n.tag === 'button' && n.textContent === 'Cancel task' && !n.hidden);
  const interruption = ui.click(cancel);
  await cancelling.entered;
  writing.reject(Error('export_cancelled'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.calls.at(-1)[0], 'cancel');
  cancelling.resolve({requested: true});
  await Promise.all([writingRequest, interruption, next]);
  assert.deepEqual(ui.calls.slice(-2), [
    ['import', {path: 'sample.pcap', capture_point: 'relay'}], ['status', {}]
  ]);
  assert.match(main.textContent, /export_cancelled/);
});

function observedPage(data, changes = {}, item = {}) {
  const {snapshot, link} = data;
  const candidate = {input: link.input, session: link.session, capture_point: 'tap',
    link: {...link, id: 'a'.repeat(64)}};
  const row = {position: 9, status: 'different', reason: null, field: null, record: {note: '<img>'}, group_records: 1,
    differences: [{field: 'packets', external: 9000, local: 5}], candidates: [candidate], ...item};
  return {snapshot, sha256: 'c'.repeat(64), source: {path: 'conn.log'}, records: 1, capture_point: 'tap',
    counts: {different: 1}, observations: [row], next_offset: null, ...changes};
}

test('saved observations require a validated local link before drill-down and expire with their snapshot', async () => {
  const data = workspaceSample('modbus');
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'import-observations') return observedPage(data);
    if (op === 'resolve-evidence-link') return {snapshot: data.snapshot, link: {...args.link, id: 'b'.repeat(64)}};
    if (op === 'refresh') {
      Object.assign(data, workspaceSample('modbus', 'f'.repeat(64)));
      return {snapshot: data.snapshot};
    }
  });
  await ui.action('Import observations');
  const main = ui.roots.get('main');
  assert.match(main.textContent, /Record 9 · different.*packets: 9000 there, 5 here/);
  assert.ok(!walk(main).some(n => n.tag === 'img'));
  const prior = ui.button('main', 'Check candidate');
  await ui.click(prior);
  assert.match(main.textContent, /Evidence link mismatch/);
  assert.doesNotMatch(main.textContent, /Open local session/);
  ui.fill('map', 'models/sample.json');
  await ui.action('Refresh snapshot');
  assert.deepEqual(ui.calls.at(-3), ['refresh', {register_map: 'models/sample.json'}]);
  const count = ui.calls.length;
  await ui.click(prior);
  assert.equal(ui.calls.length, count);
  assert.doesNotMatch(main.textContent, /Check candidate|Evidence link mismatch/);
});

test('the ports of the devices are sent only after a change, and an empty input means the usual one', async () => {
  const data = workspaceSample('modbus');
  let fails = false;
  const ui = await workspaceUI(data, op => {
    if (op === 'status') return {snapshot: data.snapshot, inputs: [], ports: {dnp3: [20000], iec104: [2404], modbus: [502, 5020]}};
    if (op === 'refresh' && fails) throw Error('no');
    if (op === 'refresh') return {snapshot: data.snapshot};
  });
  const main = ui.roots.get('main');
  const field = name => walk(main).find(n => n.attrs?.id === `ws-${name}-ports`);
  const sent = async () => {
    const from = ui.calls.length;
    await ui.action('Refresh snapshot');
    return ui.calls.slice(from).find(call => call[0] === 'refresh')?.[1];
  };
  assert.equal(field('modbus').value, '502, 5020');
  assert.deepEqual(await sent(), {});
  ui.fill('modbus-ports', '5020 1502,502 ');
  ui.fill('iec104-ports', '');
  const ports = {modbus: [5020, 1502, 502], dnp3: [20000]};
  // One that failed has to be sent again.
  fails = true;
  assert.deepEqual(await sent(), {ports});
  fails = false;
  assert.deepEqual(await sent(), {ports});
  assert.deepEqual(await sent(), {});
  for (const wrong of ['65536', 'x', '-1']) {
    ui.fill('dnp3-ports', wrong);
    assert.equal(await sent(), undefined);
    assert.match(main.textContent, /Invalid number/);
  }
});

test('ports that were named elsewhere, or typed during a refresh, are not lost', async () => {
  const data = workspaceSample('modbus');
  const known = {dnp3: [20000], iec104: [2404], modbus: [502]};
  let during = () => {};
  const ui = await workspaceUI(data, op => {
    if (op === 'status') return {snapshot: data.snapshot, inputs: [], ports: {...known}};
    if (op === 'import') return {};
    if (op !== 'refresh') return;
    during();
    return {snapshot: data.snapshot};
  });
  const main = ui.roots.get('main');
  const field = name => walk(main).find(n => n.attrs?.id === `ws-${name}-ports`).value;
  const sent = async () => {
    const from = ui.calls.length;
    await ui.action('Refresh snapshot');
    return ui.calls.slice(from).find(call => call[0] === 'refresh')[1];
  };
  known.modbus = [502, 5020];
  ui.fill('dnp3-ports', '20100');
  during = () => ui.fill('iec104-ports', '2500');
  assert.deepEqual(await sent(), {ports: {modbus: [502, 5020], dnp3: [20100], iec104: [2404]}});
  assert.equal(field('modbus'), '502, 5020');
  known.dnp3 = [20100];
  during = () => {};
  assert.deepEqual(await sent(), {ports: {modbus: [502, 5020], dnp3: [20100], iec104: [2500]}});
  known.iec104 = [2500];
  assert.deepEqual(await sent(), {});
  // Nor by an import, whose answer says what the workspace knows.
  known.modbus = [502];
  ui.fill('dnp3-ports', '20200');
  ui.fill('path', 'x.pcap');
  await ui.action('Import');
  assert.deepEqual([field('modbus'), field('dnp3')], ['502', '20200']);
});

test('only the capture points of this snapshot can be chosen, and one without a name too', async () => {
  const data = workspaceSample('modbus');
  const unnamed = {store: 'local', key: 'plain.pcap', version: 'v1'};
  const inputs = [{input: data.link.input, capture_point: unnamed}, {input: 'e'.repeat(64), capture_point: 'imported later'}];
  const ui = await workspaceUI(data, op => {
    if (op === 'status') return {snapshot: data.snapshot, snapshot_inputs: [data.link.input], inputs};
    if (op === 'refresh') return {snapshot: data.snapshot};
    if (op !== 'search-sessions') return;
    const page = indexedPage(data);
    return {...page, rows: page.rows.map(row => ({...row, capture_point: unnamed}))};
  });
  const main = ui.roots.get('main');
  const points = () => walk(main).find(n => n.attrs.id === 'ws-explorer-point').children.map(n => n.textContent);
  assert.deepEqual(points(), ['All', 'Unnamed · plain.pcap']);
  assert.match(main.textContent, /Unnamed · plain\.pcap · VLAN/);
  ui.fill('explorer-point', 'Unnamed · plain.pcap');
  await ui.action('Search sessions');
  assert.deepEqual(ui.calls.at(-1)[1].within, {capture_point: unnamed});
  // The next snapshot holds all inputs.
  await ui.action('Refresh snapshot');
  assert.deepEqual(points(), ['All', 'Unnamed · plain.pcap', 'imported later']);
});

test('an unnamed capture point can be chosen, and a failed import leaves no earlier records', async () => {
  const data = workspaceSample('modbus');
  const unnamed = {store: 'local', key: 'plain.pcap', version: 'v1'};
  let fail = false;
  const ui = await workspaceUI(data, op => {
    if (op === 'status') return {snapshot: data.snapshot, inputs: [{input: 'd'.repeat(64), capture_point: unnamed}]};
    if (op !== 'import-observations') return;
    if (fail) throw Error('unreadable_export');
    return observedPage(data, {capture_point: unnamed});
  });
  const main = ui.roots.get('main');
  const choices = walk(main).find(n => n.attrs.id === 'ws-observed-point');
  assert.equal(choices.textContent, 'Not known · suggest onlyUnnamed · plain.pcap');
  ui.fill('observed', 'conn.log');
  ui.fill('observed-point', '0');
  await ui.action('Import observations');
  assert.deepEqual(ui.calls.at(-1)[1],
    {snapshot: data.snapshot, system: 'zeek', path: 'conn.log', tolerance_ns: 0, capture_point: unnamed});
  assert.match(main.textContent, /Record 9/);
  fail = true;
  await ui.action('Import observations');
  assert.match(main.textContent, /unreadable_export/);
  assert.doesNotMatch(main.textContent, /Record 9/);
});

test('saved imports are listed, reopened by page and status, and offer no links from another snapshot', async () => {
  const data = workspaceSample('modbus');
  const older = {snapshot: 'e'.repeat(64), next_offset: 200};
  const {sha256, ...header} = observedPage(data, older);
  const ui = await workspaceUI(data, op => {
    if (op === 'list-observations') return {saved: [{...header, sha256}]};
    if (op === 'read-observations') return observedPage(data, older);
  });
  const main = ui.roots.get('main');
  await ui.action('List saved imports');
  assert.match(main.textContent, /conn.log · 1 records · another snapshot/);
  await ui.action('Open import');
  assert.deepEqual(ui.calls.at(-1), ['read-observations', {sha256}]);
  assert.match(main.textContent, /Record 9[^]*Local session \w+ at tap/);
  assert.doesNotMatch(main.textContent, /Check candidate/);
  await ui.action('1 different');
  assert.deepEqual(ui.calls.at(-1), ['read-observations', {sha256, status: 'different', offset: 0}]);
  await ui.action('More records');
  assert.deepEqual(ui.calls.at(-1), ['read-observations', {sha256, status: 'different', offset: 200}]);
});

test('a baseline report under another snapshot is never displayed', async () => {
  const data = workspaceSample('modbus');
  const ui = await workspaceUI(data, op => {
    if (op === 'baseline-run') return {basis: {snapshot: '0'.repeat(64)}, run: 'wrong-version', results: []};
  });
  ui.fill('rules', '{"rules":[{"bin_ns":9007199254740993}]}');
  await ui.action('Run baseline');
  assert.match(ui.roots.get('main').textContent, /safe integers/);
  assert.equal(ui.calls.at(-1)[0], 'unassigned');
  ui.fill('rules', '{"rules":[]}');
  await ui.action('Run baseline');
  assert.equal(ui.calls.at(-1)[0], 'baseline-run');
  assert.match(ui.roots.get('main').textContent, /snapshot_mismatch/);
  assert.doesNotMatch(ui.roots.get('main').textContent, /wrong-version/);
});

test('a baseline takes UTC times and shows who did what, when, and what was not covered', async () => {
  const data = workspaceSample('modbus');
  const run = JSON.parse(readFileSync(new URL('../../tools/tests/fixtures/schema_samples/anomaly-run.v2.json', import.meta.url)));
  run.basis.snapshot = data.snapshot;
  for (const row of run.results) {
    for (const bin of row.bins) for (const item of bin.evidence ?? []) item.link.snapshot = data.snapshot;
  }
  const [peer] = run.results.filter(row => row.bins.some(bin => bin.alert));
  const [{start_ns, evidence: [first]}] = peer.bins.filter(bin => bin.alert);
  run.not_evaluated.push({capture_point: 'plant', input: first.link.input, session: first.link.session, reason: 'replay_limit',
    initiator: {address: '2001:db8::1', port: 41000}, responder: {address: '2001:db8::2', port: 502},
    first_ns: '1700000040000000000', last_ns: null});
  const side = (outcome, reason, denominator) => ({outcome, reason, denominator, baseline_bins: 5});
  const change = {change: 'coverage_lost', rule: peer.rule.id, feature_key: peer.feature_key, start_ns,
    old: side('alert', 'peer_not_in_baseline', 5), new: side('partial_scope', 'baseline_coverage', 4)};
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'status') return {snapshot: data.snapshot, inputs: [{input: first.link.input, capture_point: 'plant'}]};
    if (op === 'baseline-run') return run;
    if (op === 'baseline-diff') return {...args, changed_inputs: ['rules_sha256'], changes: [change]};
  });
  const main = ui.roots.get('main');
  const field = name => walk(main).find(n => n.tag === 'label' && n.textContent.startsWith(name)).children[1];
  const times = {'Baseline start': '2023-11-14 22:14:00', 'Baseline end': '2023-11-14T22:19Z',
    'Comparison start': '1700086440000000000', 'Comparison end': '2023-11-15 22:19:00.000000001 UTC'};
  for (const [name, value] of Object.entries(times)) field(name).value = value;
  const refused = async pattern => {
    const before = ui.calls.length;
    await ui.action('Run baseline');
    assert.match(main.textContent, pattern);
    assert.equal(ui.calls.length, before);
  };
  await refused(/whole bin/);
  field('Comparison end').value = '2023-02-31 00:00';
  await refused(/Enter a UTC time such as/);
  field('Comparison end').value = '2023-11-15 22:19:00';
  await ui.action('Run baseline');
  const {rules} = ui.calls.at(-1)[1].rules;
  assert.deepEqual(rules.map(rule => rule.feature), ['new_peer', 'new_function_code', 'write_rate', 'process_range']);
  for (const rule of rules) {
    assert.deepEqual([rule.baseline, rule.held_out, rule.bin_ns, rule.minimum_coverage], [
      ['1700000040000000000', '1700000340000000000'], ['1700086440000000000', '1700086740000000000'],
      60000000000, {numerator: 3, denominator: 4}]);
    assert.ok(!('certainty' in rule));
  }
  const alerts = run.results.flatMap(row => row.bins).filter(bin => bin.alert);
  assert.match(main.textContent, new RegExp(`Alerts${alerts.length}Candidate alerts0`));
  assert.doesNotMatch(main.textContent, /A candidate alert could be wrong|only a candidate/);
  assert.match(main.textContent, /All \d connections or parts that it rests on were read again from the packets\./);
  for (const shown of [
    /Client 192\.0\.2\.9 · Server 192\.0\.2\.2:502 · Unit 1/, /Requests in this bin: 2; in the baseline: 0/,
    /Writes in this bin: 5; most in one baseline bin: 1/, /pressure \(input register 200\)/,
    /Observed 4\.3 to 9 bar; baseline 4 to 4\.4 bar/,
    /Not evaluated: \[2001:db8::1\]:41000 → \[2001:db8::2\]:502 · 2023-11-14 22:14:00\.000 UTC to Time unknown · replay_limit/,
    /5 of 5 baseline bins covered/
  ]) assert.match(main.textContent, shown);
  field('Connections with missing packets').value = 'candidate';
  alerts[0].outcome = 'candidate_alert';
  alerts[0].checked = {connections: 1, of: 9};
  delete alerts[1].checked;
  await ui.action('Run baseline');
  assert.ok(ui.calls.at(-1)[1].rules.rules.every(rule => rule.certainty === 'candidate'));
  assert.match(main.textContent, new RegExp(`Alerts${alerts.length - 1}Candidate alerts1.*A candidate alert could be wrong.*candidate_alert`, 's'));
  assert.match(main.textContent, /1 of 9 connections or parts that it rests on were read again from the packets\. So it is only a candidate\./);
  assert.match(main.textContent, /An earlier version made this run\. Nobody read its connections a second time\./);
  const link = walk(main).find(n => n.tag === 'button' && n.textContent.includes('192.0.2.9:'));
  assert.match(link.textContent, /^2023-11-15 22:.* · 192\.0\.2\.9:\d+ → 192\.0\.2\.2:502 · function \d+ · /);
  await ui.click(link);
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot: data.snapshot, link: first.link}]);
  field('Earlier run').value = run.run;
  await ui.action('Compare runs');
  assert.match(main.textContent, /coverage_lost · .*Client 192\.0\.2\.9.*Earlier: alert .*5 of 5.*Selected: partial_scope \(baseline_coverage\), 4 of 5/);
});


test('indexed sessions bind IP and port to one endpoint and keep grouped paging on drill-down', async () => {
  const data = workspaceSample('modbus');
  const cursor = {offset: 25, sha256: 'f'.repeat(64)};
  const ui = await workspaceUI(data, (op, args) => {
    if (op !== 'search-sessions' || !args.group_by) return;
    return {...indexedPage(data), group_by: 'tcp_closed', next_cursor: args.cursor ? null : cursor,
      coverage: {sessions: 37, untimed: 4, gaps: [{input: data.link.input, member: 2}]},
      rows: [{value: args.cursor ? null : false, sessions: 2}]};
  });
  ui.fill('address', '2001:db8::1');
  ui.fill('port', '0');
  ui.fill('minimum', '18446744073709551615');
  ui.fill('group', 'tcp_closed');
  await ui.action('Search sessions');
  const where = {or: [{initiator_ip: '2001:db8::1', initiator_port: 0},
    {responder_ip: '2001:db8::1', responder_port: 0}], frame_count_ge: '18446744073709551615'};
  const plan = {snapshot: data.snapshot, where, limit: 25, group_by: 'tcp_closed'};
  assert.deepEqual(ui.calls.at(-1), ['search-sessions', plan]);
  assert.match(ui.roots.get('main').textContent, /37 in snapshot.*4 without start time.*recording gap/);
  await ui.action('Next page');
  const grouped = ui.calls.at(-1);
  assert.deepEqual(grouped, ['search-sessions', {...plan, cursor}]);
  const group = walk(ui.roots.get('main')).find(n => n.className === 'explorer-group');
  assert.match(group.textContent, /No TCP state/);
  await ui.click(group);
  assert.deepEqual(ui.calls.at(-1)[1].where, {and: [where, {tcp_closed: null}]});
  await ui.action('← Back to groups');
  assert.deepEqual(ui.calls.at(-1), grouped);
  const before = ui.calls.length;
  await ui.click(group);
  assert.equal(ui.calls.length, before);
  ui.fill('port', '65536');
  await ui.action('Search sessions');
  assert.equal(ui.calls.length, before);
  assert.match(ui.roots.get('main').textContent, /Enter a port/);
  await ui.action('Reset filters');
  assert.deepEqual(ui.calls.at(-1)[1].where, {});
  await ui.action('Open session');
  assert.deepEqual(ui.calls.at(-1), ['open', {snapshot: data.snapshot, link: data.link}]);
});

test('sessions of a period, also behind a group, and a snapshot with too many to list', async () => {
  const data = workspaceSample('modbus');
  let refuse = false;
  const ui = await workspaceUI(data, (op, args) => {
    if (op !== 'search-sessions') return;
    if (refuse) throw Object.assign(Error('view_limit'), {artifact: 'sessions', action: 'choose_period'});
    if (args.group_by) return {...indexedPage(data), group_by: 'transport', rows: [{value: 'tcp', sessions: 2}]};
  });
  const main = ui.roots.get('main');
  ui.fill('from', '2023-11-14 22:13:00');
  ui.fill('until', '2023-11-14 22:14');
  ui.fill('group', 'transport');
  await ui.action('Search sessions');
  const time_ns = ['1699999980000000000', '1700000040000000000'];
  assert.deepEqual(ui.calls.at(-1)[1].time_ns, time_ns);
  assert.match(main.textContent, /in this period/);
  await ui.click(walk(main).find(n => n.className === 'explorer-group'));
  assert.deepEqual(ui.calls.at(-1)[1].time_ns, time_ns);
  // One of the two times is enough.
  ui.fill('from', '');
  await ui.action('Search sessions');
  assert.deepEqual(ui.calls.at(-1)[1].time_ns, [String(-(2n ** 127n)), time_ns[1]]);
  const before = ui.calls.length;
  ui.fill('from', '2023-11-14 22:14');
  await ui.action('Search sessions');
  assert.equal(ui.calls.length, before);
  assert.match(main.textContent, /end time must be after/);
  refuse = true;
  await ui.action('Reset filters');
  assert.equal(ui.calls.at(-1)[1].time_ns, undefined);
  assert.match(main.textContent, /too many sessions to list at once/);
});

test('sessions of a capture point, network, VLAN, TCP sign and likely protocol', async () => {
  const data = workspaceSample('modbus');
  const inputs = [{input: 'e'.repeat(64), capture_point: 'right'}, {input: data.link.input, capture_point: 'left'}];
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'status') return {snapshot: data.snapshot, inputs};
    if (op === 'search-sessions' && args.group_by) {
      return {...indexedPage(data), group_by: 'transport', rows: [{value: 'tcp', sessions: 1}]};
    }
  });
  const main = ui.roots.get('main');
  const asked = () => ui.calls.at(-1)[1];
  assert.equal(asked().within, undefined);
  assert.match(main.textContent, /left · VLAN 7 in 9 · start not captured/);
  ui.fill('address', '10.0.0.0/8');
  ui.fill('port', '502');
  ui.fill('explorer-point', 'left');
  ui.fill('vlan', '7');
  ui.fill('tcp', 'open');
  ui.fill('application', 'modbus');
  ui.fill('group', 'transport');
  await ui.action('Search sessions');
  const within = {capture_point: 'left', networks: ['10.0.0.0/8'], vlan: 7, tcp: {closed: false}, application: 'modbus'};
  assert.deepEqual(asked().within, within);
  assert.deepEqual(asked().where, {or: [{initiator_port: 502}, {responder_port: 502}]});
  assert.match(main.textContent, /1 in this selection/);
  await ui.click(walk(main).find(n => n.className === 'explorer-group'));
  assert.deepEqual(asked().within, within);
  const before = ui.calls.length;
  for (const wrong of ['4096', '-1', 'seven']) {
    ui.fill('vlan', wrong);
    await ui.action('Search sessions');
    assert.equal(ui.calls.length, before);
    assert.match(main.textContent, /Enter a VLAN/);
  }
  await ui.action('Reset filters');
  assert.equal(asked().within, undefined);
  ui.fill('vlan', 'None');
  await ui.action('Search sessions');
  assert.deepEqual(asked().within, {vlan: null});
});

/** What the server counts for a complete case of a connection with five transactions. */
const caseInventory = (link, {annotations = {labels: {saved: 2, unrelated: 0, left_out: 3},
  assets: {saved: 1, unrelated: 0, left_out: 4}}, ...fields} = {}) => ({
  mode: 'self_contained', contents_sha256: '7'.repeat(64), sessions: 1,
  other_captures: [{file: 'yard/line-7.pcap'}, {point: 'tap-2'}],
  folder: 'investigation/cases', bytes: 48200, snapshot: link.snapshot,
  findings: [{link, closure: 'reproducible_offline',
    pairing: {association: 'candidate', pairing_status: 'paired', pairing_reason: 'candidate_unverified_boundary'},
    packets: {content: 13, listed: 13, session: 13}, transactions: {selected: 1, others: 4},
    indexes: [{member: 0, file: 'plant.pcap', included: true, bytes: 900, packets: 26}],
    recorder: {interfaces: 1, notes: [], more: 0},
    capture_files: 0, register_maps: 0, annotations, cites: {}, search: true, ...fields}]
});

async function caseUI(reply) {
  const data = workspaceSample('modbus');
  const ui = await workspaceUI(data, (op, args) => op.startsWith('case-') ? reply(op, args, data) : undefined);
  await ui.action('Open session');
  const main = ui.roots.get('main');
  const form = walk(main).find(n => n.className === 'case-form');
  const boxes = () => walk(form).filter(n => n.attrs.type === 'checkbox');
  const choose = (field, value) => {
    field.value = value;
    for (const handler of field.events.get('change')) handler();
  };
  return {ui, data, form, boxes, choose, names: () => walk(form).find(n => n.tag === 'select'),
    kind: value => choose(walk(form).find(n => n.attrs.value === value), value)};
}

test('the transaction that is open becomes a case only after its contents were seen and agreed to', async () => {
  let fail = '';
  const {ui, data, form, boxes} = await caseUI((op, _args, {link, snapshot}) => {
    if (op === 'case-preview') return caseInventory(link);
    if (fail) throw Object.assign(Error(fail), {artifact: 'selections', action: 'reduce_input'});
    return {file: 'investigation/cases/x.zip', manifest_sha256: 'f'.repeat(64), pin: 'e'.repeat(64), snapshot,
      closures: ['reproducible_offline']};
  });
  const saving = () => walk(form).filter(n => n.tag === 'button' && n.textContent === 'Save as a case');
  // Nothing can be saved before the contents were shown.
  assert.deepEqual([saving().length, boxes().length], [0, 0]);
  const note = walk(form).find(n => n.tag === 'textarea');
  note.value = 'Raised by hand';
  await ui.action('Show what would be saved');
  const request = {snapshot: data.snapshot, mode: 'self_contained', annotations: 'related',
    selections: [{link: data.link, bundle_sha256: data.bundles[0].bundle_sha256,
      query: {operation: 'search-sessions', ...ui.calls.find(([op]) => op === 'search-sessions')[1]}}]};
  assert.deepEqual(ui.calls.at(-1), ['case-preview', request]);
  for (const shown of [/Packets with their content13C/, /This one and 4 others in the same connection/,
    /Not verified\. The reply could belong to another request\. \(paired, candidate_unverified_boundary\)/,
    /3 saved, 7 not saved/, /For plant\.pcap\. They list 26 packets by position and digest, also of other connections/,
    /names all captures of this snapshot, without their packets: file yard\/line-7\.pcap, tap-2/, /47\.1 KiB without your note/,
    /investigation\/cases in the workspace\. Nothing is sent anywhere\./]) assert.match(form.textContent, shown);

  // Packets and names of devices are agreed to one by one.
  const [packets, names] = boxes();
  assert.match(form.textContent, /Save the content of 13 packets\..*Save 3 names of devices/);
  const before = ui.calls.length;
  for (const checked of [[false, false], [true, false], [false, true]]) {
    [packets.checked, names.checked] = checked;
    await ui.action('Save as a case');
    assert.match(form.textContent, /Confirm what the case has first/);
  }
  assert.equal(ui.calls.length, before);
  packets.checked = true;
  await ui.action('Save as a case');
  assert.deepEqual(ui.calls.at(-1), ['case-export',
    {...request, contents_sha256: '7'.repeat(64), include_raw_bytes: true, note: 'Raised by hand'}]);
  assert.match(form.textContent, /Saved and checked.*Nothing in the file shows who made it.*investigation\/cases\/x\.zip/);
  assert.deepEqual([packets.checked, names.checked], [false, false]);
  for (const [code, shown] of [['case_selection', /case_selection/], ['case_changed', /is different now\. Look at it again/]]) {
    packets.checked = names.checked = true;
    fail = code;
    await ui.action('Save as a case');
    assert.match(form.textContent, shown);
  }
});

test('a case says what else it would give away', async () => {
  const notes = [{kind: 'application', text: 'Dumpcap'}, {kind: 'filter', text: 'host 10.0.0.9'}, {kind: 'other', text: null}];
  const devices = [1, 2, 3, 4, 5, 6].map(n => `10.0.0.${n}`);
  const {ui, form} = await caseUI((_op, _args, {link}) => caseInventory(link, {
    recorder: {interfaces: 2, notes, more: 20},
    cites: {baseline: {documents: 3, other_addresses: devices, other_sessions: 1},
      coverage: {documents: 1, other_addresses: [], other_sessions: 0}}}));
  await ui.action('Show what would be saved');
  for (const shown of [/23 notes about 2 interfaces and the packets: program “Dumpcap”, capture filter “host 10\.0\.0\.9”, something else that cannot be shown here and 20 more/,
    /Save the content of 13 packets and 23 notes of the recorder\./,
    /the alert, its run and its rules \(names 1 other connection and 6 other devices: 10\.0\.0\.1, .*10\.0\.0\.5 and 1 more\), what is missing from the capture/])
    assert.match(form.textContent, shown);
});

test('each kind of case says what a receiver can check, and another choice needs another look', async () => {
  const {ui, form, boxes, choose, names, kind} = await caseUI((op, {mode, annotations}, {link, snapshot}) => {
    if (op === 'case-export') return {file: 'x.zip', manifest_sha256: 'f'.repeat(64), snapshot};
    const content = {self_contained: 13, selected_records: 2, references_only: 0}[mode];
    const few = {packets: {content, listed: 13, session: 13}, transactions: {selected: 1, others: 0},
      indexes: [{member: 0, file: 'plant.pcap', included: false, bytes: 900, packets: 26}],
      closure: {selected_records: 'selected_records'}[mode] ?? 'reproducible_with_sources'};
    const kept = annotations === 'all' ? [5, 3, 0] : [0, 0, 5];
    return {...caseInventory(link, {...few, annotations: {
      labels: {saved: kept[0], unrelated: kept[1], left_out: kept[2]}, assets: {saved: 0, unrelated: 0, left_out: 0}}}), mode};
  });
  for (const says of [/Complete.*decode them again without this workspace/, /cannot decode the connection again/,
    /No packets.*needs the capture files to check anything more/]) assert.match(form.textContent, says);

  choose(names(), 'all');
  await ui.action('Show what would be saved');
  assert.match(form.textContent, /5 saved, 3 of them of devices that are not in this connection/);
  assert.match(form.textContent, /1 capture file without one/);
  // This complete case has no room for the index, so somebody needs the capture files.
  assert.match(form.textContent, /somebody needs the original capture files/);
  assert.equal(boxes().length, 2);

  kind('selected_records');
  assert.equal(boxes().length, 0);
  assert.equal(names().parent.hidden, true);
  await ui.action('Show what would be saved');
  assert.match(form.textContent, /2, 11 more only by file, position and digest/);
  assert.equal(boxes().length, 1);
  boxes()[0].checked = true;
  await ui.action('Save as a case');
  let [, sent] = ui.calls.at(-1);
  assert.deepEqual([sent.mode, sent.annotations, sent.include_raw_bytes], ['selected_records', 'none', true]);

  kind('references_only');
  await ui.action('Show what would be saved');
  assert.match(form.textContent, /Packets with their contentNone, 13 more only by/);
  assert.equal(boxes().length, 0);
  await ui.action('Save as a case');
  [, sent] = ui.calls.at(-1);
  assert.deepEqual([sent.mode, sent.annotations, 'include_raw_bytes' in sent], ['references_only', 'none', false]);

  kind('self_contained');
  assert.equal(names().parent.hidden, false);
});

test('contents that arrive after another choice are not shown for it', async () => {
  let answer;
  const {ui, form, boxes, kind} = await caseUI((_op, _args, {link}) =>
    new Promise(resolve => { answer = () => resolve(caseInventory(link)); }));
  const looking = ui.action('Show what would be saved');
  await new Promise(resolve => setTimeout(resolve));
  kind('references_only');
  answer();
  await looking;
  assert.equal(boxes().length, 0);
  assert.doesNotMatch(form.textContent, /Packets with their content/);
});

test('a case names the search that its session came from, without the page', async () => {
  const data = workspaceSample('modbus');
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'query' && !args.cursor) return {...workspacePage(data), next_cursor: 'next'};
    if (op === 'case-preview') throw Error('case_limit');
  });
  await ui.action('Exact capture scope');
  ui.fill('transport', 'tcp');
  await ui.action('Search sessions');
  await ui.action('Next page');
  assert.equal(ui.calls.at(-1)[1].cursor, 'next');
  await ui.action('Open session');
  await ui.action('Show what would be saved');
  const [, request] = ui.calls.at(-1);
  assert.deepEqual(request.selections[0].query, {operation: 'query', snapshot: data.snapshot, transport: 'tcp'});
});

async function packetFieldUI(event, delay = null) {
  const requests = [];
  const net = event.kind === 'network.observed';
  const ref = {seq: event.sequence, protocol: event.protocol};
  const row = {
    frame: '4', size: 320, original: 320, link: 1, section: '0', interface: '0',
    network: net ? ref : {seq: '7', transport: 'tcp', session: '1'},
    messages: net ? [] : [ref], network_count: 1, message_count: net ? 0 : 1
  };
  const ui = harness(async (path, args) => {
    if (path === 'event') {
      requests.push([path, args.sequence]);
      return {event, spans: event.evidence.spans.slice(0, 256), truncated: event.evidence.spans.length > 256};
    }
    assert.equal(path, 'packet');
    assert.equal(args.frame, '4');
    assert.equal(args.count, 256);
    requests.push([path, args.start]);
    if (delay && args.start === 256) await delay.wait();
    return {packet_start: String(args.start), captured_length: '320', source_start: '1000',
      hex: '41'.repeat(Math.min(256, 320 - args.start))};
  });
  await ui.run(`selectJob('A'); frameDetails($('#main'), ${JSON.stringify(row)}, jobBinding())`);
  const root = ui.roots.get('main');
  const nodes = cls => walk(root).filter(node => node.className === cls);
  const hex = () => nodes('hex-words').flatMap(node => node.children);
  const hits = () => hex().filter(n => n.className === 'hit').map(n => Number(n.attrs.title.split(' ')[1]));
  return {ui, root, requests, hits, nodes, hex};
}

function splitProductMessage() {
  // The event lookup also includes a 256-span preview. All frame 4 evidence
  // falls outside that preview, and its second contribution is on page two.
  const spans = Array.from({length: 256}, (_, i) => ({
    frame: '6', packet_start: String(54 + i), start: String(i), end: String(i + 1)
  }));
  spans.push(
    {frame: '4', packet_start: '54', start: '256', end: '260'},
    {frame: '3', packet_start: '54', start: '260', end: '264'},
    {frame: '4', packet_start: '301', start: '264', end: '268'}
  );
  return {
    sequence: '22', kind: 'protocol.message', protocol: 'enip_cip', status: 'ambiguous',
    stream_range: {start: '1500', end: '1768'}, evidence: {byte_length: '268', spans},
    data: {
      decoder_version: 'product-framing/3', support: 'implemented-partial', consumed: '268',
      issues: ['cip_service_subset'], fields: {
        cip_service_observations: [{service: 'read', detail: 'long'.repeat(50)}],
        sender_context: '18446744073709551615', empty: '', invalid: '7'
      },
      field_ranges: [
        {name: 'cip_service_observations', start: '257', end: '266'},
        {name: 'sender_context', start: '265', end: '267'},
        {name: 'empty', start: '258', end: '258'},
        {name: 'invalid', start: '265', end: '270'}
      ]
    }
  };
}

test('packet details select product fields beyond the event preview and page across split bytes', async () => {
  const {ui, root, requests, hits, nodes, hex} = await packetFieldUI(splitProductMessage());
  const [services, context] = nodes('wire-field');
  assert.equal(nodes('wire-field').length, 2);
  assert.match(nodes('wire-message')[0].textContent, /ambiguous · #22/);
  assert.match(root.textContent, /implemented-partial.*Decoder note · cip service subset/);
  assert.match(root.textContent, /Skipped invalid field/);
  const preview = services.children[1].textContent;
  assert.match(preview, /^\[\{"service":"read".*…$/);
  assert.ok(preview.length <= 161);
  assert.equal(context.children[1].textContent, '18446744073709551615');
  await ui.click(services);
  assert.deepEqual(hits(), [55, 56, 57]);
  await ui.click(walk(root).find(n => n.attrs['aria-label'] === 'Next bytes'));
  assert.deepEqual(hits(), [301, 302]);
  await ui.click(hex()[301 - 256]);
  assert.deepEqual(hits(), [301, 302], 'reverse selection stays on the clicked page');
  await ui.click(walk(root).find(n => n.attrs['aria-label'] === 'Previous bytes'));
  await ui.click(context);
  assert.deepEqual(hits(), [302, 303]);
  assert.equal(nodes('hex-text').flatMap(n => n.children).filter(n => n.className === 'hit').length, 2);
  await ui.click(hex()[302 - 256]);
  assert.equal(context.attrs['aria-pressed'], 'true', 'an overlapping field keeps its selection');
  await ui.click(hex()[301 - 256]);
  assert.equal(services.attrs['aria-pressed'], 'true');
  await ui.click(nodes('wire-message')[0]);
  assert.deepEqual(hits(), [54, 55, 56, 57]);
  assert.deepEqual(requests, [['packet', 0], ['event', '22'], ['packet', 256], ['packet', 0],
    ['packet', 256], ['packet', 0]]);
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('a late product field page cannot replace a newer selection', async () => {
  const delayed = barrier();
  const {ui, hits, nodes} = await packetFieldUI(splitProductMessage(), delayed);
  const [services, context] = nodes('wire-field');
  const pending = ui.click(context);
  await delayed.entered;
  await ui.click(services);
  delayed.resolve();
  await pending;
  assert.deepEqual(hits(), [55, 56, 57]);
  assert.equal(services.attrs['aria-pressed'], 'true');
  assert.equal(ui.roots.get('notice').textContent, '');
});

test('metadata-only product framing v2 keeps decimal strings and limits decoder notes', async () => {
  const {ui, root, nodes, hits} = await packetFieldUI({
    sequence: '20', kind: 'protocol.message', protocol: 'opcua_tcp', status: 'candidate',
    evidence: {byte_length: '28', spans: [{frame: '4', packet_start: '54', start: '0', end: '28'}]},
    data: {decoder_version: 'product-framing/2', support: 'metadata-only', consumed: '28',
      issues: Array.from({length: 9}, (_, i) => 'issue_' + i),
      fields: {message_type: 'ACK', receive_buffer: '65536'},
      field_ranges: [
        {name: 'message_type', start: '0', end: '3'}, {name: 'receive_buffer', start: '12', end: '16'}
      ]}
  });
  assert.equal(nodes('wire-note').length, 8);
  assert.match(root.textContent, /metadata-only.*Showing the first 8 decoder notes/);
  await ui.click(ui.button('main', 'receive buffer65536'));
  assert.deepEqual(hits(), [66, 67, 68, 69]);
});

test('LLDP fields use network evidence while ordinary network rows need only packet bytes', async () => {
  const event = {
    sequence: '12', kind: 'network.observed', protocol: 'lldp', status: 'candidate',
    evidence: {byte_length: '50', spans: [{frame: '4', packet_start: '14', start: '0', end: '50'}]},
    data: {decoder_version: 'product-framing/3', support: 'implemented-partial', consumed: '50',
      issues: [], fields: {ttl_seconds: '120', lldp_tlvs: [{type: 3, value: {shutdown: false}}]},
      field_ranges: [
        {name: 'ttl_seconds', start: '18', end: '20'}, {name: 'lldp_tlvs', start: '0', end: '50'}
      ]}
  };
  const {ui, requests, hits, nodes, hex} = await packetFieldUI(event);
  assert.deepEqual(requests, [['packet', 0], ['event', '12']]);
  await ui.click(hex()[32]);
  assert.equal(nodes('wire-field')[0].attrs['aria-pressed'], 'true');
  assert.deepEqual(hits(), [32, 33]);
  await ui.click(nodes('wire-field')[1]);
  assert.deepEqual(hits(), Array.from({length: 50}, (_, i) => 14 + i));
  const ordinary = await packetFieldUI({...event, protocol: 'tcp'});
  assert.deepEqual(ordinary.requests, [['packet', 0]]);
  assert.equal(ordinary.nodes('wire-field').length, 0);
});

test('decoded-field pivots reset the page, preserve exact values and paginate past sparse results', async () => {
  const queries = [];
  const ui = harness(async (path, args) => {
    if (path === 'status') return status('complete');
    assert.equal(path, 'query');
    queries.push({...args});
    return {rows: [], next: '1001', has_more: args.after === '0', scanned: 1000};
  });
  await ui.run("selectJob('A'); S.after = '7'; S.history = ['1']; " +
    "applyFieldFilter(jobBinding(), 'ptp', 'fields.clock', '18446744073709551614')");
  const main = ui.roots.get('main');
  assert.match(main.textContent, /Choose Next to check later events/);
  assert.equal(ui.run('S.view'), 'Packets & events');
  assert.equal(ui.run('S.history.length'), 0);
  assert.equal(queries[0].field, 'fields.clock');
  assert.equal(queries[0].value, '18446744073709551614');
  assert.equal(queries[0].op, 'eq');
  await ui.click(ui.button('main', 'Next →'));
  assert.deepEqual(queries[1], {...queries[0], after: '1001'});
  await ui.click(ui.button('main', '← Previous'));
  assert.deepEqual(queries[2], queries[0]);
  await ui.click(ui.button('main', 'Clear'));
  assert.equal(queries[3].field, undefined);
  assert.equal(queries[3].protocol, undefined);
  await ui.run("applyProtocolFilter(jobBinding(), 'dns')");
  assert.equal(queries[4].protocol, 'dns');
  assert.equal(queries[4].field, undefined);
  assert.equal(queries[4].after, '0');
});

test('combine endpoint, time, session and nested event fields through the display form', async () => {
  let applied;
  const ui = harness(async (path, args) => {
    if (path === 'status') return status('complete');
    assert.equal(path, 'query');
    applied = {...args};
    return {rows: [], has_more: false};
  });
  await ui.run("selectJob('A'); S.view = 'Packets & events'; render()");
  const form = walk(ui.roots.get('main')).find(n => n.tag === 'form');
  const fill = (label, value) => {
    walk(form).find(n => n.attrs['aria-label'] === label).value = value;
  };
  fill('Field path', 'questions.0.name');
  fill('Field comparison', 'contains');
  fill('Field value', 'example.test');
  fill('Endpoint IP', '192.0.2.1');
  fill('Endpoint port', '53');
  fill('Session ID', '17');
  fill('From · Unix ns', '-10');
  fill('Through · Unix ns', '1000000000000000000');
  await form.events.get('submit')[0]({preventDefault() {}});
  assert.deepEqual(applied, {
    job: 'A', kind: '', protocol: '', frame: '', status: '', field: 'questions.0.name',
    op: 'contains', value: 'example.test', ip: '192.0.2.1', port: '53', session: '17',
    start_ns: '-10', end_ns: '1000000000000000000', limit: 200, after: '0'
  });
});

test('field and endpoint selections never follow a job change', async () => {
  const ui = harness(async path => {
    if (path === 'status') return status('complete');
    if (path === 'query') return {rows: [], has_more: false};
    throw new Error(path);
  });
  await ui.run("selectJob('A'); applyFieldFilter(jobBinding(), 'dns', 'questions.0.name', 'example.net')");
  assert.equal(ui.run('S.filters.value'), 'example.net');
  await ui.run("selectJob('B'); render()");
  assert.equal(ui.run('S.filters.value'), undefined);
  assert.equal(ui.run('S.filters.protocol'), undefined);
});

test('a missing view requires explicit publication and reruns the same pinned query', async () => {
  const data = workspaceSample('modbus');
  let pending = true;
  const ui = await workspaceUI(data, (op, args) => {
    if (op === 'search-sessions' && pending) {
      throw Object.assign(Error('projection_unavailable'), {
        action: 'publish_sessions', provider: 'duckdb'
      });
    }
    if (op === 'publish-sessions') {
      assert.deepEqual(args, {snapshot: data.snapshot});
      pending = false;
      return {snapshot: data.snapshot};
    }
  });
  assert.equal(pending, true);
  assert.match(ui.roots.get('main').textContent, /no session view in duckdb/);
  const first = ui.calls.find(([op]) => op === 'search-sessions');
  await ui.action('Publish session view');
  assert.deepEqual(ui.calls.at(-1), first);
  assert.ok(ui.button('main', 'Open session'));
});

test('sparse continuation stops after 20 pages and keeps the last page cursor', async () => {
  const queries = [];
  const ui = harness(async (path, args) => {
    if (path === 'status') return status('complete');
    assert.equal(path, 'query');
    queries.push(args.after);
    return {rows: [], next: String(Number(args.after) + 1000), has_more: true, scanned: 1000};
  });
  await ui.run("selectJob('A'); applyFieldFilter(jobBinding(), 'ptp', 'fields.clock', '3')");
  await ui.click(ui.button('main', 'Find next match'));
  assert.equal(queries.length, 21);
  assert.equal(ui.run('S.after'), '20000');
  await ui.click(ui.button('main', 'Next →'));
  assert.equal(queries.at(-1), '21000');
});

test('a stopped or superseded sparse search cannot install its delayed page', async () => {
  for (const action of ['stop', 'clear']) {
    const late = barrier();
    const ui = harness(async (path, args) => {
      if (path === 'status') return status('complete');
      if (args.after === '1000') return late.wait();
      return {rows: [], next: '1000', has_more: true, scanned: 1000};
    });
    await ui.run("selectJob('A'); applyFieldFilter(jobBinding(), 'ptp', 'fields.clock', '3')");
    const pending = ui.click(ui.button('main', 'Find next match'));
    await late.entered;
    await ui.click(ui.button('main', action === 'stop' ? 'Stop search' : 'Clear'));
    late.resolve({rows: [], next: '2000', has_more: false, scanned: 1000});
    await pending;
    assert.equal(ui.run('S.after'), '0');
    assert.equal(ui.run('S.filters.field'), action === 'stop' ? 'fields.clock' : undefined);
  }
});

test('a progressive field search can continue into a later batch without a state change', async () => {
  let events = '1';
  const requests = [];
  const ui = harness(async (path, args) => {
    if (path === 'status') return {...status(), layout: 'progressive', events};
    assert.equal(path, 'query');
    requests.push({...args});
    if (args.after === '0') return {rows: [], next: '1', has_more: false, scanned: 1};
    return {
      rows: [{sequence: '2', kind: 'protocol.message', status: 'observed', protocol: 'dns'}],
      next: '2', has_more: false, scanned: 1
    };
  });
  await ui.run("selectJob('A'); beginInspection('1'); " +
    "applyFieldFilter(jobBinding(), 'dns', 'questions.0.name', 'example.net')");
  const main = ui.roots.get('main');
  const field = walk(main).find(n => n.attrs['aria-label'] === 'Field value');
  field.value = 'unsaved.example';
  assert.match(main.textContent, /Searched through event 1.*decoding pending/);
  assert.equal(ui.button('main', 'Find next match').disabled, true);
  events = '2';
  await ui.interval();
  events = '3';
  await ui.interval();
  assert.equal(requests.length, 1);
  assert.match(main.textContent, /Searched through event 1.*3 committed.*more events available/);
  assert.equal(walk(main).find(n => n.attrs['aria-label'] === 'Field value').value, 'unsaved.example');
  const advance = ui.button('main', 'Find next match');
  assert.equal(advance.disabled, false);
  await ui.click(advance);
  assert.deepEqual(requests[1], {...requests[0], after: '1'});
  assert.match(main.textContent, /protocol.message/);
  assert.match(main.textContent, /Searched through event 3.*decoding pending/);
  assert.equal(ui.button('main', 'Find next match').disabled, true);
  assert.equal(ui.run('S.selected'), '1');
  assert.equal(ui.run('S.history.length'), 1);
});

test('a progressive search never skips events reported while its query is in flight', async () => {
  const first = barrier();
  const continuation = barrier();
  const requests = [];
  let events = '1';
  const ui = harness(async (path, args) => {
    if (path === 'status') return {...status(), layout: 'progressive', events};
    requests.push(args.after);
    return args.after === '0' ? first.wait() : continuation.wait();
  });
  const opening = ui.run("selectJob('A'); applyFieldFilter(jobBinding(), 'dns', 'id', '3')");
  await first.entered;
  events = '4';
  await ui.interval();
  first.resolve({rows: [], next: '0', has_more: false, scanned: 0});
  await opening;
  assert.match(ui.roots.get('main').textContent, /Searched through event 1.*4 committed/);
  assert.equal(ui.button('main', 'Find next match').disabled, false);
  const search = ui.click(ui.button('main', 'Find next match'));
  await continuation.entered;
  assert.deepEqual(requests, ['0', '1']);
  await ui.click(ui.button('main', 'Stop search'));
  events = '5';
  await ui.interval();
  continuation.resolve({rows: [{sequence: '2'}], next: '2', has_more: false, scanned: 1});
  await search;
  assert.equal(ui.run('S.after'), '0');
  assert.equal(ui.run('S.rows.length'), 0);
  assert.match(ui.roots.get('main').textContent, /Searched through event 1.*5 committed/);
  assert.equal(ui.button('main', 'Find next match').disabled, false);
});

test('progressive Next keeps exact positions and stops following on job cancellation', async () => {
  let events = '9007199254740992';
  let state = 'running';
  const queries = [];
  const ui = harness(async (path, args) => {
    if (path === 'status') return {...status(state), layout: 'progressive', events};
    queries.push(args.after);
    return {rows: [], next: args.after, has_more: false};
  });
  await ui.run("selectJob('A'); applyProtocolFilter(jobBinding(), 'dns')");
  events = '9007199254740993';
  await ui.interval();
  const next = ui.button('main', 'Next →');
  assert.equal(next.disabled, false);
  await ui.click(next);
  assert.deepEqual(queries, ['0', '9007199254740992']);
  assert.match(ui.roots.get('main').textContent, /Searched through event 9,007,199,254,740,993/);
  state = 'cancelled';
  await ui.interval();
  assert.doesNotMatch(ui.roots.get('main').textContent, /decoding pending/);
  assert.equal(ui.run('S.updateEventCoverage'), null);
});

test('provisional records give way to the native index while progressive decoding is still running', async () => {
  let preview = {snapshot: 'prefix', provisional: true, packets: '1'};
  const ui = harness(async (path, args) => {
    if (path === 'status') return {...status(), layout: 'progressive', events: '0', preview};
    assert.equal(path, 'quick');
    assert.equal(args.snapshot, preview.snapshot);
    return {rows: [{frame: '1', bytes: 1, hex: '41', source_start: '40',
      session: preview.provisional ? null : 'session', native: {}}]};
  });
  await ui.run("selectJob('A'); S.view='Packet inspector'; render()");
  const main = ui.roots.get('main');
  assert.match(main.textContent, /PROVISIONAL/);
  assert.doesNotMatch(main.textContent, /Unassigned|Pause decoding/);
  await ui.click(ui.button('main', '1'));
  assert.match(ui.roots.get('inspector').textContent, /ORIGINAL RECORD VERIFIED/);
  assert.doesNotMatch(ui.roots.get('inspector').textContent, /Decode this session/);
  preview = {snapshot: 'native', packets: '123', sessions: '1', unassigned: '1'};
  await ui.interval();
  assert.match(main.textContent, /123 PACKETS · 1 SESSIONS/);
  assert.match(ui.roots.get('inspector').textContent, /Decode this session/);
  assert.match(main.textContent, /Pause decoding/);
  assert.doesNotMatch(main.textContent, /PROVISIONAL/);
});

test('initial polling keeps watching a provisional page without drawing it twice', async () => {
  let polls = 0;
  const pages = [];
  const ui = harness(async (path, args) => {
    if (path === 'start') return {id: 'A', mode: 'rust'};
    if (path === 'jobs') return {jobs: []};
    if (path === 'status') {
      const provisional = ++polls < 5;
      const preview = {snapshot: provisional ? 'early' : 'native', provisional, packets: '1'};
      return {...status(), layout: 'quick', events: '0', preview};
    }
    assert.equal(path, 'quick');
    pages.push(args.snapshot);
    return {rows: []};
  });
  await ui.run('globalThis.setTimeout = resolve => resolve(); startJob()');
  assert.deepEqual(pages, ['early', 'native']);
  assert.equal(polls, 6);
});
