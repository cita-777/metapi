import { createContext, useContext } from 'react';

/** 图表提示框和数据表里的固定用词。图表源码默认英文，页面用 ChartWordsProvider 换成自己的语言。 */
export const ENGLISH_CHART_WORDS = {
  total: 'Total',
  value: 'Value',
  share: 'Share',
  moved: 'Moved',
  median: 'Median',
  p95: '95th',
  p99: '99th',
  part: 'Part',
  time: 'Time',
  range: 'Range',
  start: 'From',
  end: 'To',
  ofParent: 'Of parent',
  ofTotal: 'Of total',
  of: (name: string) => `Of ${name}`,
  stayedFrom: (stage: string) => `Stayed from ${stage}`,
  atOrUnder: (unit: string, value: string) => `of ${unit} at or under ${value}`,
  over: (limit: string) => `Over the ${limit}`,
};

export type ChartWords = typeof ENGLISH_CHART_WORDS;

const ChartWordsContext = createContext<ChartWords>(ENGLISH_CHART_WORDS);

export const ChartWordsProvider = ChartWordsContext.Provider;
export const useChartWords = () => useContext(ChartWordsContext);
