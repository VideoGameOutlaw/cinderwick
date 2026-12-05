import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  workers: 1,
  timeout: 60_000,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:5331/cinderwick/',
    launchOptions: { args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'] },
  },
  webServer: {
    command: 'node serve.mjs',
    url: 'http://127.0.0.1:5331/cinderwick/',
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
