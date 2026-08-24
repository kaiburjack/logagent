// A stock NestJS application context, so logagent meets the framework's own
// ConsoleLogger -- startup lines, contexts, levels, an error with its stack
// -- rather than lines a test wrote to look real. Nothing about logging is
// configured.
require('reflect-metadata');
const { NestFactory } = require('@nestjs/core');
const { Module, Logger } = require('@nestjs/common');

class AppModule {}
Module({})(AppModule);

async function main() {
  await NestFactory.createApplicationContext(AppModule);
  const log = new Logger('NoiseService');
  let i = 0;
  setInterval(() => {
    i++;
    log.log(`order ${i} accepted`);
    if (i % 5 === 0) log.warn(`queue depth ${i} above the soft limit`);
    if (i % 7 === 0) log.debug(`cache refreshed after order ${i}`);
    if (i % 11 === 0) {
      try {
        JSON.parse('{broken');
      } catch (e) {
        log.error(`order sync failed: ${e.message}`, e.stack);
      }
    }
  }, 3000);
}

main();
