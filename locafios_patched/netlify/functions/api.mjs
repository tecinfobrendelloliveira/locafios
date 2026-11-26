import serverless from 'serverless-http';
import { app, initialize } from '../../server.js';

const expressHandler = serverless(app);

export async function handler(event, context) {
  // O rewrite do Netlify pode entregar o caminho interno da Function. Normalizamos
  // para que as rotas Express continuem recebendo /api/... exatamente como no local.
  const functionPrefix = '/.netlify/functions/api';
  let requestPath = event.path || '/';
  if (requestPath.startsWith(functionPrefix)) {
    requestPath = requestPath.slice(functionPrefix.length) || '/';
  }
  if (!requestPath.startsWith('/api/')) {
    requestPath = `/api${requestPath === '/' ? '' : requestPath}`;
  }
  event.path = requestPath;

  await initialize();
  return expressHandler(event, context);
}
