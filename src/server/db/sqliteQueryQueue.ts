/** SQLite 的事务与事务外查询共用同一个先进先出执行队列。 */
export { createSerialQueue as createSqliteQueryQueue } from '../shared/async.js';
