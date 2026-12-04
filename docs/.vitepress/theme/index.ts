import DefaultTheme from 'vitepress/theme';
import { h } from 'vue';
import HomePage from './HomePage.vue';
import './style.css';
import './landingMotion.css';

export default {
  extends: DefaultTheme,
  Layout: () => h(DefaultTheme.Layout, null, {
    'home-hero-before': () => h(HomePage),
  }),
};
