import { config } from '../config.js';
import { runSqliteMigrations } from './sqliteMigrations.js';

if (config.dbType === 'sqlite') {
  runSqliteMigrations();
} else {
  console.log(`[db] Skipping SQLite migrations for ${config.dbType}; external schema bootstrap runs during server startup.`);
}
