import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {createServer as createViteServer} from 'vite';
import {engineClient} from './server/engine/engineClient.ts';
import {createApiRouter} from './server/routes.ts';

async function startServer() {
  const app = express();
  app.use(express.json({limit: '2mb'}));

  app.use('/api', createApiRouter());

  const distDir = path.resolve(process.cwd(), 'dist');
  if (process.env.NODE_ENV === 'production' && fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const PORT = Number(process.env.PORT) || 3000;
  const HOST = process.env.HOST || '127.0.0.1';
  const server = app.listen(PORT, HOST, () => {
    console.log(`Zainder Recovery Pro (dev) listening on http://${HOST}:${PORT}`);
  });

  const SECONDARY_PORT = Number(process.env.SECONDARY_PORT) || (PORT === 3000 ? 3001 : 0);
  const secondaryServer =
    SECONDARY_PORT > 0
      ? app
          .listen(SECONDARY_PORT, HOST, () => {
            console.log(`Zainder Recovery Pro mirror on http://${HOST}:${SECONDARY_PORT}`);
          })
          .on('error', () => {
            // Ignore if secondary local port is unavailable
          })
      : null;

  const shutdown = () => {
    engineClient.shutdown();
    secondaryServer?.close();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start the Zainder Recovery Pro dev server:', err);
  process.exit(1);
});
