// Shared DOM and transport doubles for controller tests and the live HTTP bridge.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import * as model from './model.mjs';

class Element {
  constructor(tag='div',text=''){this.tag=tag;this.children=[];this.events=new Map();this.attrs={};this.style={};this.dataset={};this._text=text;this._value='';this.classList={toggle(){},add(){}};}
  append(...nodes){for(const n of nodes){n.parent=this;this.children.push(n);}}
  replaceChildren(...nodes){this.children=[];this._text='';this._value='';this.append(...nodes);}
  setAttribute(k,v){this.attrs[k]=String(v);if(k==='value')this._value=String(v);if(k==='data-seq')this.dataset.seq=v;}
  addEventListener(k,fn){const handlers=this.events.get(k)??[];handlers.push(fn);this.events.set(k,handlers);}
  get textContent(){return this._text+this.children.map(n=>n.textContent).join('');}
  set textContent(v){this.children=[];this._text=String(v);}
  get firstElementChild(){return this.children[0];}
  querySelector(selector){return walk(this).find(n=>selector.startsWith('.')?n.className===selector.slice(1):n.tag===selector)??null;}
  closest(tag){for(let n=this;n;n=n.parent)if(n.tag===tag)return n;return null;}
  scrollIntoView(){}
  querySelectorAll(selector){return walk(this).filter(n=>n.tag===selector);}
  get options(){return this.children.filter(n=>n.tag==='option');}
  get value(){return this._value||(this.tag==='select'?this.options[0]?.value??'':'');}
  set value(v){this._value=String(v);}
  get selectedIndex(){return this.options.findIndex(n=>n.value===this.value);}
  set selectedIndex(i){this.value=this.options[i]?.value??'';}
  remove(){if(this.parent)this.parent.children=this.parent.children.filter(n=>n!==this);}
}
function walk(n){return [n,...n.children.flatMap(walk)];}
function page(){
  const roots=new Map();for(const id of ['nav','notice','inspector','stats','footer-source','binding','run-label','cancel','jobs','start','open-library','capture','mode','profile','main','title'])roots.set(id,new Element());
  const document={createElementNS:(_,t)=>new Element(t),createElement:t=>new Element(t),createTextNode:t=>new Element('#text',String(t)),querySelector(selector){const id=selector.slice(1);return [...roots.values()].flatMap(walk).find(n=>n.attrs.id===id)??roots.get(id)??null;},querySelectorAll(){return [];}};
  return {roots,document};
}

// The application is ES modules served without a build step. Each test wants an instance of
// its own, so the harness links the modules into one script and runs it in a fresh context:
// it follows the imports from app.js, checks each imported name against the exports of the
// module it names, and drops the import statements and the `export` keywords. model.mjs is
// not linked; the context provides its exports as globals, as it always has. Linking into one
// scope hides a missing import, so app.test.mjs checks import lists and loads
// the real module graph as well.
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
  const context=vm.createContext({...model,document,performance,Node:Element,URLSearchParams,location:{hash:'',pathname:'/'},sessionStorage:{getItem(){return null;}},history:{replaceState(){}},reply,requestAnimationFrame:fn=>fn(),setInterval:fn=>intervals.push(fn)});
  vm.runInContext(appScript()+'\napi=reply;',context);
  return {roots,run:code=>vm.runInContext(code,context),interval:()=>intervals[0](),button(root,name){const b=walk(roots.get(root)).find(n=>n.tag==='button'&&n.textContent===name);assert.ok(b,'Missing button '+name);return b;},click:b=>b.events.get('click')[0]()};
}
function status(state='running'){return {state,mode:'rust',source_name:'fixture',source_binding:'bytes_and_spans_checked',packets:'1',events:'1',source_bytes:'1'};}

async function transactionUI(load, check, omitted = false, registerMap = null) {
  const ui = harness(async (path, args, post) => {
    if (path === 'status') return status('complete');
    assert.equal(args.job, 'A');
    assert.equal(post, true);
    if (path === 'bundles/check') return check(args);
    assert.equal(path, 'bundles');
    const expected = ['job', 'payload_bytes_omitted'];
    if ('register_map_sha256' in args) {
      expected.push('register_map_sha256');
      assert.equal(args.register_map_sha256, registerMap.sha256);
    }
    assert.deepEqual(Object.keys(args).sort(), expected);
    return {bundles: await load(args.payload_bytes_omitted, args.register_map_sha256)};
  });
  await ui.run(`selectJob('A'); S.bundleAvailable=true; S.omitPayload=${Boolean(omitted)};
    S.registerMap=${JSON.stringify(registerMap)}; S.view='Transactions'; render()`);
  ui.find = text => {
    const row = walk(ui.roots.get('main')).find(n => n.tag === 'button' && n.textContent.includes(text));
    assert.ok(row, 'missing ' + text);
    return row;
  };
  ui.marks = () => walk(ui.roots.get('inspector'))
    .filter(n => n.attrs['data-frame'])
    .map(n => [n.attrs['data-frame'], ...walk(n).filter(c => c.tag === 'mark').map(c => c.textContent)]);
  return ui;
}

// One snapshot panel on its own page. `reply` answers each request the panel sends.
function mountPanel(create, snapshot, reply) {
  const {document, roots} = page();
  Object.assign(globalThis, {Node: Element, document});
  const sent = [], opened = [], searches = [], adopted = [];
  const panel = create({
    current() {},
    openTransaction: (row, search) => { opened.push(row); searches.push(search); },
    adopt: async pin => { adopted.push(pin); panel.adopt(pin, []); },
    request: async (op, args, guard) => {
      guard();
      sent.push([op, args]);
      return reply(op, args);
    }
  });
  roots.get('main').append(panel.root);
  panel.adopt(snapshot, []);
  const all = () => walk(panel.root);
  const named = name => all().filter(n => n.tag === 'button' && n.textContent === name);
  return {
    panel, sent, opened, searches, adopted, all, named,
    text: () => panel.root.textContent,
    press: (name, i = 0) => {
      assert.ok(named(name)[i], 'Missing button ' + name);
      return named(name)[i].events.get('click')[0]();
    },
    fill: (id, value) => {
      const field = all().find(n => n.attrs.id === id);
      assert.ok(field, 'Missing field ' + id);
      field.value = value;
      for (const handler of field.events.get('input') ?? []) handler();
    }
  };
}

export {Element, harness, moduleGraph, mountPanel, page, status, transactionUI, walk};

// A request and response can both contain registers. Follow the actual pager
// until the requested role, field name and value are visible in one row.
export async function selectField(ui, role, name, value) {
  const layer = walk(ui.roots.get('main')).find(n =>
    n.tag === 'section' && n.textContent.includes('Decoded values'));
  assert.ok(layer, 'missing decoded values layer');
  for (;;) {
    const controls = walk(layer).filter(n => n.tag === 'button');
    const field = controls.find(n => n.className === 'tx-field' &&
      n.textContent.startsWith(role + name) && n.textContent.includes(value));
    if (field) return ui.click(field);
    const next = controls.find(n => n.textContent === 'Next →');
    assert.ok(next && !('disabled' in next.attrs), 'missing field ' + name);
    const previous = layer.textContent;
    await ui.click(next);
    assert.notEqual(layer.textContent, previous, 'field pager did not advance');
  }
}
