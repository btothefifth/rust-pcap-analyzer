// Browser entry point. The application is the ES modules beside this file, served as they are:
// there is no build step.
import {setCaptures} from './library.mjs';
import {S, jobBinding} from './state.mjs';
import {adoptSessionToken, api, jobApi} from './api.mjs';
import {$, notice, safe} from './ui.mjs';
import {poll, refreshJobs, selectJob} from './jobs.mjs';
import {buildNav, hideView, render} from './views.mjs';

// Ask the server what it offers, list the captures and the runs, and draw the first view.
async function init() {
  if (!S.token) {
    notice(
      'Open the exact local URL printed by the launcher; its fragment contains the session ' +
        'token.',
      true
    );
    $('#start').disabled = true;
    return;
  }
  const c = await api('config');
  if ($('#layout')) $('#layout').value = c.event_layout ?? 'legacy';
  S.bundleAvailable = c.bundle_available === true;
  S.registerMap = c.register_map ?? null;
  S.recorders = c.recorders > 0;
  $('#mode').value = c.engine_available ? 'rust' : 'container';
  $('#profile').disabled = !c.engine_available;
  $('#mode option[value="rust"]').disabled = !c.engine_available;
  if (c.workspace_available !== true) hideView('Investigator');
  if (c.research_catalog_available === false) hideView('Case catalog');
  const captures = await api('captures');
  S.captureRoot = c.root_label;
  S.view = 'Capture library';
  setCaptures(captures);
  if (captures.files.length) $('#capture').value = captures.files[0].path;
  await refreshJobs();
  if (!c.engine_available) {
    notice(
      'Rust engine is not configured. Container-only inspection is available; build product ' +
        'and launch with --engine for protocol analysis.'
    );
  }
  await render();
}

function runNotice(mode) {
  notice(mode === 'container'
    ? 'Container inspection only. Protocol analysis is unavailable for this run.'
    : 'Rust observations remain provisional until complete source binding.');
}

async function startJob() {
  $('#start').disabled = true;
  try {
    const r = await api(
      'start',
      {capture: $('#capture').value, mode: $('#mode').value, layout: $('#layout')?.value || undefined, profile: $('#profile').value},
      true
    );
    selectJob(r.id);
    S.view = 'Packet inspector';
    await refreshJobs();
    runNotice(r.mode);
    await render();
    if (['quick', 'progressive'].includes(S.status?.layout)) {
      for (let attempt = 0; attempt < 16; attempt++) {
        const preview = S.status.preview;
        if ((preview && !preview.provisional) || S.status.error) break;
        const selected = jobBinding(null, S.renderRequest);
        await new Promise(resolve => setTimeout(resolve, 35));
        await poll(selected);
        if (preview?.snapshot !== S.status.preview?.snapshot || S.status.error) await render();
      }
    }
  } finally {
    $('#start').disabled = false;
  }
}

// While the selected job is queued or running, read its status and redraw when it changes.
function followRunningJob() {
  if (S.view !== 'Investigator' && S.job && ['running', 'queued', 'cancelling'].includes(S.status?.state)) {
    return safe(async () => {
      const before = S.status;
      const selected = jobBinding(null, S.renderRequest);
      await poll(selected);
      const published = S.status.layout === 'progressive' &&
        !Number(before.events) && Number(S.status.events) > 0;
      if (published || before.state !== S.status.state || before.preview?.snapshot !== S.status.preview?.snapshot ||
          !!before.paused !== !!S.status.paused) await render();
      else S.updateEventCoverage?.();
    });
  }
}

adoptSessionToken();
buildNav();
$('#jobs').addEventListener('change', () =>
  safe(async () => {
    const chosen = $('#jobs').value;
    const changed = chosen !== S.job;
    selectJob(chosen);
    S.view = chosen ? 'Packet inspector' : 'Capture library';
    await render();
    if (changed && S.job === chosen) {
      if (S.status && !S.status.error) runNotice(S.status.mode);
      else if (!S.status) notice('Select a file from your local capture directory.');
    }
  })
);
$('#open-library').addEventListener('click', () => safe(async () => {
  S.view = 'Capture library';
  await render();
  $('#capture').focus();
}));
$('#mode').addEventListener('change', () => {
  $('#profile').disabled = $('#mode').value === 'container';
});
$('#capture').addEventListener('keydown', e => {
  if (e.key === 'Enter') $('#start').click();
});
$('#start').addEventListener('click', () => safe(startJob));
$('#cancel').addEventListener('click', () =>
  safe(async () => {
    await jobApi(jobBinding(), 'cancel', {}, true);
    await render();
  })
);
safe(init);
setInterval(followRunningJob, 1000);
