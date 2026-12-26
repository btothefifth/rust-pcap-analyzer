// Run via python3 -B -m scripts.test_browser. The token never appears in process arguments.
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');

async function exercise(browser, {origin, token, storage}) {
  const page = await browser.newPage({viewport: {width: 1440, height: 940}, serviceWorkers: 'block'});
  const failures = [];
  page.on('pageerror', error => failures.push(error.message));
  page.on('response', response => {
    if (!response.ok()) failures.push([response.status(), new URL(response.url()).pathname]);
  });
  await page.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    failures.push('Unexpected non-local request');
    return route.abort();
  });
  page.setDefaultTimeout(10000);
  const click = (area, name) => area.getByRole('button', {name, exact: true}).click();
  const contains = (area, text) => area.getByText(text, {exact: false}).filter({visible: true}).first().waitFor({state: 'visible'});
  const panel = async selector => {
    const el = page.locator(selector);
    await el.locator(':scope > summary').click();
    return el;
  };
  try {
    await page.goto(origin + '/#token=' + token);
    if (storage) {
      await checkStorage(page, storage, click, contains);
      assert.deepEqual(failures, []);
      return;
    }
    await page.getByTitle('Analyze modbus_fc23_split.pcap', {exact: true}).click();
    await page.locator('tr[data-frame="1"]').waitFor();
    assert.match(await page.locator('#jobs option:checked').textContent(), /complete$/);
    const filter = page.getByLabel('Display filter', {exact: true});
    await filter.fill('modbus port:502');
    await filter.press('Enter');
    await contains(page, '4 shown');
    const address = page.locator('.wire-field').filter({hasText: '43981'});
    for (const [frame, byte] of [[4, 'ab'], [5, 'cd']]) {
      const row = page.locator('tr[data-frame="' + frame + '"]');
      if (frame === 4) await row.click();
      else await page.locator('tr[data-frame="4"]').press('ArrowDown');
      await contains(page.locator('.wire-tree'), 'Frame ' + frame);
      assert.equal(await row.getAttribute('aria-selected'), 'true');
      await address.click();
      assert.deepEqual(await page.locator('.hex-words .hit').allTextContents(), [byte]);
    }
    await click(page, 'Follow session');
    await contains(page, '7 shown');
    assert.match(await filter.inputValue(), /^session:\d+$/);
    await click(page, 'Clear filters');
    await page.waitForFunction(() => document.querySelector('.display-filter input').value === '');
    await page.locator('.activity-bars button:enabled').first().click();
    await click(page, 'Clear time');
    await contains(page, '7 shown');
    await page.setViewportSize({width: 390, height: 845});
    await page.locator('tr[data-frame="6"]').click();
    await contains(page.locator('.wire-tree'), 'Frame 6');
    await click(page, 'Events');
    await contains(page.locator('#title'), 'Packets & events');
    await page.setViewportSize({width: 1440, height: 940});
    await click(page, 'Open capture');
    await page.locator('#library .file-line').first().waitFor();

    await page.getByTitle('Analyze dnp3_split_valid.pcap', {exact: true}).click();
    await page.locator('tr[data-frame="4"]').click();
    const messages = page.getByLabel('Message in frame');
    await messages.selectOption({index: 1});
    const group = page.locator('.wire-field').filter({hasText: /^group1$/});
    await group.click();
    assert.deepEqual(await page.locator('.hex-words .hit').allTextContents(), ['01']);
    await click(page, 'Events');
    await page.locator('#main [data-seq]').first().click();
    await contains(page.locator('#inspector'), 'EVENT');
    await page.locator('#nav button[data-view="Packet inspector"]').click();
    await page.locator('tr[data-frame="5"]').click();
    await contains(page.locator('.wire-tree'), 'Frame 5');
    await click(page, 'Events');
    await contains(page.locator('#title'), 'Packets & events');
    assert.equal(await page.locator('#inspector').textContent(), '');
    await click(page, 'Open capture');
    for (const [capture, label, parts] of [
      ['split.pcap', 'keep alive seconds', [[4, ['00']], [5, ['3c']]]],
      ['lldp.pcap', 'ttl seconds', [[1, ['00', '78']]]],
      ['neighbor.pcap', 'router lifetime seconds', [[2, ['07', '08']]]],
      ['socketcan.pcap', 'can id flags', [[1, ['00', '00', '01', '23']], [2,['81', '23', '45', '67']]]],
      ['ptp_timing.pcap', 'sequence id', [[1, ['12', '34']], [2, ['12', '34']]]],
      ['ieee802154.pcap', 'destination pan', [[1, ['34', '12']]]],
      ['bacnet_mstp_services.pcap', 'header crc', [[1, ['2a']]]]
    ]) {
      await page.getByTitle('Analyze ' + capture, {exact: true}).click();
      for (const [frame, bytes] of parts) {
        await page.locator('tr[data-frame="' + frame + '"]').click();
        await contains(page.locator('.wire-tree'), 'Frame ' + frame);
        if (capture === 'neighbor.pcap') {
          await contains(page.locator('.wire-tree .facts').filter({hasText: 'Destination'}), 'fe80::1');
          await contains(page.locator('.wire-tree .facts').filter({hasText: 'Destination'}), 'fe80::2');
        }
        await page.locator('.wire-field').filter({hasText: label}).click();
        assert.deepEqual(await page.locator('.hex-words .hit').allTextContents(), bytes);
      }
      if (capture === 'split.pcap') {
        await page.locator('#nav button[data-view="Overview"]').click();
        const stats = page.getByRole('table', {name: 'Protocol statistics'});
        await click(stats, 'mqtt');
        await contains(page.locator('#title'), 'Packets & events');
        const message = page.locator('#main tr[data-seq]').filter({hasText: 'protocol.message'});
        await message.first().click();
        const field = 'fields.keep_alive_seconds';
        await page.getByTitle('Show contributing bytes for ' + field, {exact: true}).click();
        for (const [frame, byte] of [[4, '00'], [5, '3c']]) {
          const button = page.getByRole('button', {name: 'Field · Frame ' + frame});
          await button.click();
          await page.locator('#hex-block button[aria-pressed=true]').filter({hasText: 'Frame ' + frame}).waitFor();
          assert.deepEqual(await page.locator('#hex-block .hex mark').allTextContents(), [byte + ' ']);
        }
        await page.getByTitle('Filter events by ' + field + ' = 60', {exact: true}).click();
        await contains(page.locator('#main'), '1 matches in');
        assert.equal(await page.getByLabel('Field path', {exact:true}).inputValue(), field);
        const compare = page.getByLabel('Field comparison', {exact: true});
        await compare.selectOption('gt');
        await click(page.locator('#main'), 'Apply');
        await contains(page.locator('#main'), '0 matches in');
        await page.setViewportSize({width: 390, height: 850});
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
        await page.setViewportSize({width: 1440, height: 940});
        await click(page.locator('#main'), 'Clear');
        await contains(page.locator('#main'), 'rows in this page');
      }
      await click(page, 'Open capture');
    }
    await page.locator('#mode').selectOption('container');
    await page.getByTitle('Analyze sample.pcapng', {exact: true}).click();
    await page.locator('tr[data-frame="1"]').waitFor();
    await contains(page.locator('.capture-strip'), 'Container only');

    await page.locator('#nav button[data-view=Investigator]').click();
    for (const point of ['local', 'relay']) {
      await page.locator('#ws-path').fill('sample.pcapng');
      await page.locator('#ws-point').fill(point);
      await click(page, 'Import');
      await page.waitForFunction(() => document.querySelector('#ws-point').value === '');
      await contains(page, 'Import verified');
    }
    await page.locator('#ws-map').fill('map.json');
    await click(page, 'Refresh snapshot');
    await contains(page, 'Snapshot ready');
    const sessions = page.locator('.explorer-session');
    await sessions.nth(3).waitFor();
    assert.equal(await sessions.count(), 4);
    await page.locator('#ws-address').fill('192.0.2.2');
    await page.locator('#ws-port').fill('502');
    await page.locator('#ws-group').selectOption('initiator_ip');
    await click(page, 'Search sessions');
    const groups = page.locator('.explorer-group');
    await groups.nth(1).waitFor();
    assert.equal(await groups.count(), 2);
    await groups.filter({hasText: '192.0.2.3'}).click();
    await sessions.nth(1).waitFor();
    assert.equal(await sessions.count(), 2);
    assert.match(await sessions.first().textContent(), /192\.0\.2\.3:.*192\.0\.2\.2:502/);
    await page.setViewportSize({width: 390, height: 844});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.setViewportSize({width: 1440, height: 940});
    await click(sessions.first(), 'Open session');
    await contains(page, 'Selected source records checked');
    await click(page, '← Back to groups');
    await groups.nth(1).waitFor();
    await page.locator('#ws-port').fill('41000');
    await page.locator('#ws-port').press('Enter');
    await contains(page, 'No matching sessions');
    await click(page, 'Reset filters');
    await sessions.nth(3).waitFor();
    await page.locator('#ws-address').fill('192.0.2.2/31');
    await page.locator('#ws-explorer-point').selectOption('relay');
    await page.locator('#ws-application').selectOption('modbus');
    await click(page, 'Search sessions');
    await contains(page.locator('.explorer-coverage'), '2 in this selection');
    assert.match(await sessions.first().textContent(), /relay/);
    await page.locator('#ws-vlan').fill('7');
    await click(page, 'Search sessions');
    await contains(page, 'No matching sessions');
    await page.setViewportSize({width: 390, height: 844});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.setViewportSize({width: 1440, height: 940});
    await click(page, 'Reset filters');
    await sessions.nth(3).waitFor();
    const devices = await panel('#ws-devices');
    await devices.locator('#ws-device-address').fill('192.0.2.2');
    await click(devices, 'List devices');
    const device = devices.locator('.ws-detail').filter({hasText: 'local'});
    await device.getByLabel('Name', {exact: true}).fill('PLC-1');
    await click(device, 'Save name');
    // The page lists the devices again once it has moved to the snapshot with the name.
    await devices.locator('input[value="PLC-1"]').waitFor();
    const registers = page.locator('#ws-registers');
    await registers.locator('#ws-register-device').fill('plc-1');
    await registers.locator('#ws-register-relation').selectOption('exchanges');
    await registers.locator('#ws-register-device').press('Enter');
    await contains(registers, 'not decoded yet');
    await click(registers, 'Decode and search again');
    await contains(registers, 'searched in full');
    await click(registers.locator('.register-row').first(), 'Show evidence');
    await contains(page.locator('#inspector'), 'record_verified');
    await page.locator('summary').getByText('Save as a case', {exact: true}).click();
    const form = page.locator('.case-form').filter({visible: true});
    await form.getByLabel('Note · what this shows').fill('First poll');
    // Each kind of case is counted by the server, and nothing is saved before that.
    assert.equal(await form.getByRole('button', {name: 'Save as a case'}).count(), 0);
    await form.getByRole('radio', {name: 'No packets'}).check();
    await click(form, 'Show what would be saved');
    await contains(form, 'more only by file, position and digest');
    assert.equal(await form.getByRole('checkbox').count(), 0);
    assert.equal(await form.getByLabel('Names of devices to save').isVisible(), false);
    await form.getByRole('radio', {name: 'Complete'}).check();
    assert.equal(await form.getByRole('button', {name: 'Save as a case'}).count(), 0);
    await click(form, 'Show what would be saved');
    await contains(form, 'Nothing is sent anywhere');
    await contains(form, 'Names of devices');
    await click(form, 'Save as a case');
    await contains(form, 'Confirm what the case has first');
    await form.getByLabel('Save the content of').check();
    for (const names of await form.getByLabel(/^\s*Save \d+ names?/).all()) await names.check();
    await click(form, 'Save as a case');
    await contains(form, 'Saved and checked');
    const cases = await panel('#ws-cases');
    await click(cases, 'Show saved cases');
    await cases.getByText('First poll', {exact: false}).first().click();
    await click(cases, 'Check it');
    await contains(cases, 'Decoded again on this computer: the saved packets gave the same result');
    await contains(cases, 'Nothing shows who made it');
    await contains(cases, 'Everything that it was made from is still in this workspace');
    await cases.getByText('Change the note', {exact: true}).click();
    await cases.getByLabel('Note', {exact: true}).fill('First poll of the pump');
    await click(cases, 'Save as a new version');
    await contains(cases, '2 saved in this workspace');
    await contains(cases, 'First poll of the pump');
    const question = await panel('#ws-questions');
    await question.locator('#ws-question-device').fill('PLC-1');
    await question.locator('#ws-question-time').fill('2030-01-01 00:00:00');
    await click(question, 'Show writes');
    await contains(question, 'The device replied that it accepted the request.');
    await page.setViewportSize({width: 390, height: 844});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    await page.setViewportSize({width: 1440, height: 940});
    const sensors = await panel('#ws-sensors');
    await click(sensors, 'Compare points');
    await contains(sensors, 'clock_unknown');
    const pin = await sensors.getByLabel('Saved comparison').inputValue();
    assert.match(pin, /^[0-9a-f]{64}$/);
    const reference = (await sensors.getByLabel('Reference point').locator('option:checked').textContent()).split(' · ')[0];
    const clocks = ['local', 'relay'].map(capture_point => ({
      schema: 'pcap-evidence.clock-model.v1', capture_point, reference,
      intervals: [{start_ns: '1699999990000000000', end_ns: '1700000010000000000',
        offset_ns: '0', uncertainty_ns: '0', basis: 'Synthetic fixture clock'}]
    }));
    await sensors.getByLabel('Clock models').fill(JSON.stringify(clocks));
    await click(sensors, 'Compare points');
    await contains(sensors, 'Reference time 1');
    assert.notEqual(await sensors.getByLabel('Saved comparison').inputValue(), pin);
    await sensors.getByLabel('Saved comparison').fill(pin);
    await click(sensors, 'Open comparison');
    await contains(sensors, 'clock_unknown');
    await sensors.getByRole('button', {name: 'Open session at local'}).first().click();
    await contains(page, 'Session evidence');

    const baseline = await panel('#ws-baselines');
    await baseline.getByLabel('Capture point').selectOption('local');
    await baseline.getByLabel('Baseline start').fill('2023-11-14 22:13:20');
    await baseline.getByLabel('Baseline end').fill('2023-11-14 22:13:24');
    await baseline.getByLabel('Comparison start').fill('1700000004000000000');
    await baseline.getByLabel('Comparison end').fill('2023-11-14T22:13:25Z');
    await click(baseline, 'Run baseline');
    await contains(baseline, 'Start and end each window on a whole bin');
    await baseline.getByLabel('Bin width').fill('1');
    await click(baseline, 'Run baseline');
    await contains(baseline, 'Client 192.0.2.3 · Server 192.0.2.2:502');
    await contains(baseline, 'write_rate_above_threshold');
    const run = await baseline.getByLabel('Selected run').inputValue();
    assert.match(run, /^[0-9a-f]{64}$/);
    const alert = baseline.locator('article').filter({hasText: 'write_rate_above_threshold'}).first();
    await contains(alert, 'Writes in this bin: 3; most in one baseline bin: 1');
    await contains(alert, '4 of 4 baseline bins covered. Not covered: 2023-11-14 22:13:24.000 UTC');
    await alert.getByText('Review this alert in a case').click();
    await click(alert, 'Show what would be saved');
    await contains(alert, 'the alert, its run and its rules');
    await alert.getByLabel('Save the content of').check();
    for (const names of await alert.getByLabel(/^\s*Save \d+ names?/).all()) await names.check();
    await click(alert, 'Save as a case');
    await contains(alert, 'Saved and checked');
    const original = await alert.getByLabel('Citing case').inputValue();
    await alert.getByLabel('Review label').selectOption('useful');
    await click(alert, 'Save review');
    await contains(alert, 'Review saved');
    assert.notEqual(await alert.getByLabel('Citing case').inputValue(), original);
    await baseline.getByLabel('Earlier run').fill(run);
    await click(baseline, 'Compare runs');
    await contains(baseline, 'Changed inputs');
    assert.equal(await baseline.locator('dd').last().textContent(), '0');

    await baseline.getByLabel('Baseline end').fill('2023-11-14 22:13:23');
    await baseline.getByLabel('Comparison start').fill('2023-11-14 22:13:23');
    await baseline.getByLabel('Comparison end').fill('2023-11-14 22:13:24');
    await click(baseline, 'Run baseline');
    await contains(baseline, '3 of 3 baseline bins covered');
    assert.notEqual(await baseline.getByLabel('Selected run').inputValue(), run);
    await click(baseline, 'Compare runs');
    await contains(baseline, 'not_compared');
    await baseline.getByLabel('Selected run').fill(run);
    await click(baseline, 'Open selected run');
    await contains(baseline, 'write_rate_above_threshold');

    const saved = await panel('#ws-observations');
    await saved.getByLabel('Path under capture directory').fill('modbus.log');
    await saved.getByLabel('Written by').selectOption('zeek');
    await saved.getByLabel('Local capture point').selectOption('local');
    await click(saved, 'Import observations');
    await contains(saved, 'Record 1 · matched');
    await click(saved, 'List saved imports');
    await click(saved, 'Open import');
    await contains(saved, 'Record 1 · matched');
    await click(saved, 'Check candidate');
    await click(saved, 'Open local session');
    await click(saved, 'Export this session');
    await contains(saved, 'Rows written');
    await click(saved, 'Read saved export');
    await contains(saved, 'Rows verified');
    await page.setViewportSize({width: 390, height: 844});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    assert.deepEqual(failures, []);
  } catch (e) {
    console.error('Workspace response', await page.locator('#notice,.ws-message,.ws-error').allTextContents(), failures);
    throw e;
  }
}

async function checkStorage(page, {layout, fail, packets, pause, cancel}, click, contains) {
  const analyze = page.getByTitle('Analyze mixed.pcap', {exact: true});
  await analyze.waitFor();
  await page.locator('#layout').selectOption(layout);
  if (pause) {
    await page.route('**/api/start', route => route.continue({
      postData: JSON.stringify({...route.request().postDataJSON(), paused: true})
    }));
  }
  const initial = performance.now();
  await analyze.click();
  const observed = {layout};
  if (layout === 'progressive' || layout === 'quick') {
    const row = page.locator('[data-native-frame="1"] button');
    await page.locator('[data-preview-frame="1"] button:enabled').waitFor();
    observed.first_packet_ms = performance.now() - initial;
    await row.waitFor();
    observed.native_packet_ms = performance.now() - initial;
    await row.click();
    await contains(page.locator('#inspector'), 'ORIGINAL RECORD VERIFIED');
    const reply = () => page.waitForResponse(r => r.url().endsWith('/api/decode'));
    for (const hit of [false, true]) {
      const pending = reply();
      const start = performance.now();
      await click(page, 'Decode this session');
      const result = await (await pending).json();
      assert.equal(result.packets, packets);
      assert.equal(result.cache_hit, hit);
      observed[hit ? 'hit_ms' : 'miss_ms'] = performance.now() - start;
    }
    await click(page, 'Next');
    await page.locator('[data-native-frame="101"]').waitFor();
    await click(page.locator('#main'), 'Sessions');
    await contains(page.locator('#main th').first(), 'First frame');
    await click(page.locator('#main'), 'All packets');
    await row.click();
    await click(page, 'Follow native session');
    await page.waitForFunction(n => document.querySelectorAll('[data-native-frame]').length === n, packets);
    await click(page.locator('#main'), 'All packets');
    await row.waitFor();
    if (cancel) await page.locator('#cancel').click();
    else if (pause) {
      await click(page, 'Resume decoding');
      await page.getByRole('button', {name: 'Decoded packets', exact: true}).waitFor();
      assert.match(await page.locator('#jobs option:checked').textContent(), /running$/);
    }
  }
  await page.waitForFunction(() => /complete|failed|cancelled|interrupted/.test(
    document.querySelector('#jobs option:checked')?.textContent), null, {timeout: 60000});
  observed.elapsed_ms = performance.now() - initial;
  const state = await page.locator('#jobs option:checked').textContent();
  if (cancel) assert.match(state, /cancelled$/);
  else if (fail) {
    assert.match(state, /failed$/);
    await contains(page.locator('#notice'), 'committed events');
  } else {
    assert.match(state, /complete$/);
    if (layout !== 'quick') {
      await page.locator('[data-view="Overview"]').click();
      await page.locator('#main table').first().waitFor();
    }
  }
  console.log(JSON.stringify(observed));
}

(async () => {
  const source = JSON.parse(readFileSync(0, 'utf8'));
  const browser = await chromium.launch({headless: process.env.PCAP_HEADED !== '1',
    executablePath: process.env.CHROME_BIN,
    args: ['--disable-background-networking', '--disable-extensions',
      ...(process.env.PCAP_HEADED === '1' && process.env.WAYLAND_DISPLAY ? ['--ozone-platform=wayland'] : [])]});
  try {
    await exercise(browser, source);
    console.log('Passed investigator loopback test in Chrome', browser.version());
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error.message.split('#token=')[0]); process.exitCode = 1; });
