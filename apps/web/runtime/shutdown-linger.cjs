// Preloaded by the production image: node -r ./shutdown-linger.cjs server.js
//
// On SIGTERM, Next.js closes its listener, lets running requests finish and
// then calls process.exit(). This keeps the process alive for
// SHUTDOWN_LINGER_SECS more (0-60, default 15) with its port closed, so
// nginx gets an instant refusal, retries on another replica and marks this
// one down before the container (and its address) disappears. Without the
// pause, a rolling deploy can leave nginx waiting on a vanished address.
'use strict';

const raw = process.env.SHUTDOWN_LINGER_SECS ?? '15';
const secs = /^\d{1,2}$/.test(raw) && Number(raw) <= 60 ? Number(raw) : 15;
let terminating = false;
let exiting = false;

process.prependListener('SIGTERM', () => {
  terminating = true;
});

const realExit = process.exit.bind(process);
process.exit = (code) => {
  if (!terminating || secs === 0) return realExit(code);
  if (exiting) return undefined;
  exiting = true;
  console.log(`requests finished; lingering ${secs}s before exit`);
  setTimeout(() => realExit(code), secs * 1000);
  return undefined;
};
