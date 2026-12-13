// scripts.qualify_sessions owns the fixture workspace, server and temporary browser profile.
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');

async function exercise({origin, token, pin, targets, provider}) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN, headless: true,
    args: ['--disable-background-networking', '--disable-extensions']
  });
  try {
    const page = await browser.newPage({serviceWorkers: 'block'});
    const failures = [];
    let pending = provider !== 'sqlite';
    page.on('pageerror', error => failures.push(error.message));
    page.on('response', r => {
      if (pending && r.status() === 400 && r.url() === origin + '/api/workspace/search-sessions') {
        pending = false;
        return;
      }
      if (!r.ok()) failures.push([r.status(), new URL(r.url()).pathname]);
    });
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === origin) return route.continue();
      failures.push('unexpected non-local request');
      return route.abort();
    });
    page.setDefaultTimeout(12000);
    const reply = op => page.waitForResponse(r => r.url() === origin + '/api/workspace/' + op);
    await page.goto(origin + '/#token=' + token);
    const ready = reply('unassigned');
    await page.locator('#nav button[data-view=Investigator]').click();
    await ready;
    if (provider !== 'sqlite') {
      assert.equal(pending, false);
      const publication = reply('publish-sessions');
      await page.getByRole('button', {name:'Publish session view', exact:true}).click();
      const built = await (await publication).json();
      assert.equal(built.identity.provider, provider);
      assert.equal(built.identity.snapshot, pin);
    }
    await page.locator('.explorer-session').nth(9).waitFor();
    assert.equal(await page.locator('.ws-pin code').textContent(), pin);
    await page.locator('#ws-group').selectOption('transport');
    await page.getByRole('button', {name: 'Search sessions', exact: true}).click();
    await page.locator('.explorer-group').filter({hasText:'TCP'}).click();
    const opened = {};
    for (const [name, session] of Object.entries(targets)) {
      const result = reply('open');
      await page.locator('.explorer-session button[data-session="' + session + '"]').click();
      const body = await (await result).json();
      assert.equal(body.link.session, session);
      assert.equal(body.snapshot, pin);
      assert.equal(body.verification, 'record_verified');
      await page.getByText('Selected source records checked', {exact:false}).waitFor();
      opened[name] = body;
    }
    await page.getByRole('button', {name:'← Back to groups'}).click();
    await page.locator('.explorer-group').nth(1).waitFor();
    assert.deepEqual(failures, []);
    return {version:browser.version(), opened};
  } finally {
    await browser.close();
  }
}

exercise(JSON.parse(readFileSync(0, 'utf8'))).then(
  result => process.stdout.write(JSON.stringify(result)),
  error => { console.error(error.message.split('#token=')[0]); process.exitCode = 1; }
);
