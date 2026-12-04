// Exercise the actual app controller with a small DOM/transport double. This
// proves request/render binding, not browser layout or live HTTP qualification.
import nodeTest from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import * as model from './model.mjs';
const test=(name,fn)=>nodeTest(name,{timeout:3000},fn);

class Element {
  constructor(tag='div',text=''){this.tag=tag;this.children=[];this.events=new Map();this.attrs={};this.style={};this.dataset={};this._text=text;this._value='';this.classList={toggle(){},add(){}};}
  append(...nodes){for(const n of nodes){n.parent=this;this.children.push(n);}}
  replaceChildren(...nodes){this.children=[];this._text='';this._value='';this.append(...nodes);}
  setAttribute(k,v){this.attrs[k]=String(v);if(k==='value')this._value=String(v);if(k==='data-seq')this.dataset.seq=v;}
  addEventListener(k,fn){const handlers=this.events.get(k)??[];handlers.push(fn);this.events.set(k,handlers);}
  get textContent(){return this._text+this.children.map(n=>n.textContent).join('');}
  set textContent(v){this.children=[];this._text=String(v);}
  get options(){return this.children.filter(n=>n.tag==='option');}
  get value(){return this._value||(this.tag==='select'?this.options[0]?.value??'':'');}
  set value(v){this._value=String(v);}
  get selectedIndex(){return this.options.findIndex(n=>n.value===this.value);}
  set selectedIndex(i){this.value=this.options[i]?.value??'';}
  remove(){if(this.parent)this.parent.children=this.parent.children.filter(n=>n!==this);}
}
function walk(n){return [n,...n.children.flatMap(walk)];}
function page(){
  const roots=new Map();for(const id of ['nav','notice','inspector','stats','footer-source','binding','run-label','cancel','jobs','start','capture','mode','profile','main','title'])roots.set(id,new Element());
  const document={createElement:t=>new Element(t),createTextNode:t=>new Element('#text',String(t)),querySelector(selector){const id=selector.slice(1);return [...roots.values()].flatMap(walk).find(n=>n.attrs.id===id)??roots.get(id)??null;},querySelectorAll(){return [];}};
  return {roots,document};
}

// The application is ES modules served without a build step. Each test wants an instance of
// its own, so the harness links the modules into one script and runs it in a fresh context:
// it follows the imports from app.js, checks each imported name against the exports of the
// module it names, and drops the import statements and the `export` keywords. model.mjs is
// not linked; the context provides its exports as globals, as it always has. Linking into one
// scope hides a missing import, so a test near the end of this file checks the import lists,
// and the last test loads the real module graph.
const IMPORT = /^import \{([^}]+)\} from '\.\/([\w.-]+)';\n/gm;
const DECLARATION = /^(export )?(?:async )?(?:function|class|const|let) ([\w$]+)/gm;
function readModule(name) {
  const source = readFileSync(new URL('./' + name, import.meta.url), 'utf8');
  const imports = [...source.matchAll(IMPORT)].map(m => ({
    from: m[2],
    names: m[1].split(',').map(s => s.trim()).filter(Boolean)
  }));
  const declarations = [...source.matchAll(DECLARATION)];
  const body = source.replace(IMPORT, '').replace(/^export /gm, '');
  assert.doesNotMatch(body, /^\s*(import|export)\b/m, name + ': unsupported import or export');
  return {
    name,
    imports,
    body,
    declared: declarations.map(m => m[2]),
    exported: declarations.filter(m => m[1]).map(m => m[2])
  };
}
// Every module app.js reaches: a module comes after the modules it imports, app.js last.
function moduleGraph() {
  const seen = new Set();
  const ordered = [];
  const visit = name => {
    if (seen.has(name)) return;
    seen.add(name);
    const module = readModule(name);
    for (const i of module.imports) visit(i.from);
    ordered.push(module);
  };
  visit('app.js');
  return ordered;
}
let linked;
function appScript() {
  if (linked) return linked;
  const modules = moduleGraph();
  const byName = new Map(modules.map(m => [m.name, m]));
  const owner = new Map();
  for (const m of modules) {
    for (const i of m.imports) {
      for (const n of i.names) {
        const message = `${m.name} imports ${n}, which ${i.from} does not export`;
        assert.ok(byName.get(i.from).exported.includes(n), message);
      }
    }
    for (const n of m.declared) {
      assert.ok(!owner.has(n), `${n} is declared by both ${owner.get(n)} and ${m.name}`);
      owner.set(n, m.name);
    }
  }
  // The tests start from an idle page: everything app.js wires up, without its first load.
  const entry = byName.get('app.js');
  assert.ok(entry.body.includes('\nsafe(init);\n'), 'app.js no longer runs safe(init)');
  linked = modules
    .filter(m => m.name !== 'model.mjs')
    .map(m => (m === entry ? m.body.replace('\nsafe(init);\n', '\n') : m.body))
    .join('\n');
  return linked;
}

function harness(reply){
  const intervals=[];
  const {roots,document}=page();
  const context=vm.createContext({...model,document,Node:Element,URLSearchParams,location:{hash:'',pathname:'/'},sessionStorage:{getItem(){return null;}},history:{replaceState(){}},reply,requestAnimationFrame:fn=>fn(),setInterval:fn=>intervals.push(fn)});
  vm.runInContext(appScript()+'\napi=reply;',context);
  return {roots,run:code=>vm.runInContext(code,context),interval:()=>intervals[0](),button(root,name){const b=walk(roots.get(root)).find(n=>n.tag==='button'&&n.textContent===name);assert.ok(b,'Missing button '+name);return b;},click:b=>b.events.get('click')[0]()};
}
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
function status(state='running'){return {state,mode:'rust',source_name:'fixture',source_binding:'bytes_and_spans_checked',packets:'1',events:'1',source_bytes:'1'};}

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
  assert.match(ui.roots.get('main').textContent, /Begin an investigation/);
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
    config: {engine_available: false, research_catalog_available: false},
    captures: {files: [{path: 'a.pcap', bytes: '24'}]},
    jobs: {jobs: [{id: 'J', source_name: 'a.pcap', state: 'complete'}]},
    start: {id: 'J', mode: 'container'},
    cancel: {},
    status: status('complete'),
    overview: {first_ns: '1', last_ns: '2', states: {observed: '1'}, protocols: {}},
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
    assert.match(main(), /Begin an investigation/);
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
      'Overview': /Capture identity & coverage.*Evidence states/,
      'Packets & events': /KEYSET PAGINATION.*1 rows in this page/,
      'Flows & sessions': /KEYSET PAGINATION.*1 rows in this page/,
      'Protocols': /KEYSET PAGINATION.*1 rows in this page/,
      'Transactions': /KEYSET PAGINATION.*1 rows in this page/,
      'Timeline': /Capture-time timeline.*Unknown timestamps/,
      'Issues': /KEYSET PAGINATION.*1 rows in this page/,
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
    assert.ok(requests.every(r => r[2] === 'Bearer T'));
  } finally {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});
