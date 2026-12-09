import { onTestFinished } from 'vitest';
import { config } from '../config.js';

export function withConfig(overrides: Partial<typeof config>) {
  const keys = Object.keys(overrides) as (keyof typeof config)[];
  const previous = Object.fromEntries(keys.map((key) => [key, config[key]]));
  onTestFinished(() => { Object.assign(config, previous); });
  Object.assign(config, overrides);
}
