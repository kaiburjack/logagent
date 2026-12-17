const express = require('express');
const morgan = require('morgan');
const pino = require('pino');
const pretty = require('pino-pretty');
const winston = require('winston');

const plog = pino(pretty());
const wlog = winston.createLogger({
  level: 'info',
  format: winston.format.simple(),
  transports: [new winston.transports.Console()],
});

const app = express();
app.use(morgan('dev'));
app.get('/', (_req, res) => res.send('ok'));
app.get('/missing', (_req, res) => res.status(404).send('no'));
app.listen(3000, '127.0.0.1', () => plog.info('listening on 3000'));

setInterval(() => fetch('http://127.0.0.1:3000/').catch(() => {}), 3000);
setInterval(() => fetch('http://127.0.0.1:3000/missing').catch(() => {}), 7000);

let n = 0;
setInterval(() => {
  n++;
  plog.info({ order: n }, 'order accepted');
  if (n % 5 === 0) plog.warn('queue deep');
  wlog.info(`shipment ${n} scheduled`);
  if (n % 6 === 0) wlog.error('carrier rejected the label');
  if (n % 9 === 0) {
    try {
      require('node:fs').readFileSync('/does-not-exist');
    } catch (e) {
      console.error(e);
    }
  }
}, 4000);
