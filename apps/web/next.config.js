/** @type {import('next').NextConfig} */
const nextConfig = {
  transpilePackages: ['@aisecurity/ui'],
  // The end-to-end run builds its own copy of the console (e2e/run.mjs), so it never shares a build
  // folder with a dev server already running on this machine.
  distDir: process.env.NEXT_DIST_DIR || '.next',
};

module.exports = nextConfig;
