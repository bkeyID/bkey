import * as bkey from '/dist/index.js';

const api = '/demo/api/siteverify/';
const form = document.querySelector('#operation');
const submitButton = document.querySelector('#submit');
const freshButton = document.querySelector('#fresh');
const status = document.querySelector('#status');
let phase = 'check';
let response;

function retrySubmission() {
  phase = 'retry';
  status.textContent = 'The receipt is not available yet. Retry the same submission.';
  submitButton.textContent = 'Retry submission';
  submitButton.disabled = false;
}

function requireFreshCheck() {
  phase = 'fresh';
  response = undefined;
  status.textContent = 'The operation is still pending. Complete a fresh CAPTCHA.';
  freshButton.hidden = false;
}

async function start() {
  const config = await fetch(`${api}config`);
  if (!config.ok) throw new Error('The example is not configured');
  const { apiOrigin, sitekey } = await config.json();
  const operation = await fetch(`${api}operations`, { method: 'POST' });
  if (!operation.ok) throw new Error('The operation could not start');
  const { operationId } = await operation.json();
  bkey.configure({ apiUrl: apiOrigin });
  const widget = bkey.render('#widget', {
    sitekey,
    callback: (token) => {
      if (phase !== 'check') return;
      response = token;
      status.textContent = 'CAPTCHA complete. Submit the operation to verify it.';
      submitButton.disabled = false;
    },
    'expired-callback': () => {
      if (phase !== 'check') return;
      submitButton.disabled = true;
      requireFreshCheck();
    },
  });
  freshButton.addEventListener('click', () => {
    phase = 'check';
    freshButton.hidden = true;
    submitButton.textContent = 'Submit operation';
    status.textContent = 'Complete the CAPTCHA to continue.';
    bkey.reset(widget);
  });
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if ((phase !== 'check' && phase !== 'retry') || !response) return;
    phase = 'submitting';
    submitButton.disabled = true;
    status.textContent = 'Verifying the result on the server.';
    try {
      const reply = await fetch(`${api}submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operationId, response }),
        signal: AbortSignal.timeout(10_000),
      });
      const result = await reply.json();
      if (reply.ok && result.status === 'complete') {
        phase = 'complete';
        response = undefined;
        status.textContent = `Operation complete. Receipt: ${result.receipt}`;
      } else if (result.status === 'operation_unknown') {
        phase = 'stopped';
        status.textContent = 'This demo operation is no longer available. Reload the page to start a new one.';
      } else if (result.status === 'fresh_required') {
        requireFreshCheck();
      } else {
        retrySubmission();
      }
    } catch {
      retrySubmission();
    }
  });
}

start().catch(() => {
  status.textContent = 'The example is unavailable. Check the demo server configuration.';
});
