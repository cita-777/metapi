export function checkRequiredJobs(input) {
  if (!input?.trim()) throw new Error('Missing needs JSON');
  const needs = JSON.parse(input);
  if (!needs || typeof needs !== 'object' || Array.isArray(needs) || !Object.keys(needs).length) {
    throw new Error('Expected a non-empty needs object');
  }
  const failed = [];
  for (const [name, job] of Object.entries(needs)) {
    if (job?.result !== 'success' && job?.result !== 'skipped') {
      failed.push(`${name}: ${job?.result ?? 'missing result'}`);
    }
  }
  if (failed.length) throw new Error(`Required checks did not pass: ${failed.join(', ')}`);
}

if (import.meta.main) {
  try {
    checkRequiredJobs(process.env.NEEDS_JSON);
    console.log('All required checks passed or were skipped.');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
