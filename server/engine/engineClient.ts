import {type ChildProcess, fork} from 'node:child_process';
import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import path from 'node:path';
import {
  CONTRACT_VERSION,
  type EngineOperationName,
  type EngineProgressEvent,
  type EngineRequest,
  type EngineResponse,
} from '../../shared/contract.ts';

interface PendingCall {
  resolve: (res: EngineResponse) => void;
  reject: (err: Error) => void;
  sessionId?: string;
}

class IsolatedEngineClient extends EventEmitter {
  private child: ChildProcess | null = null;
  private pending = new Map<string, PendingCall>();
  private activeSessionRequests = new Map<string, string>();

  private ensureWorker(): ChildProcess {
    if (this.child && this.child.connected) {
      return this.child;
    }

    const workerPath = path.resolve(process.cwd(), 'server', 'engine', 'workerProcess.ts');
    const child = fork(workerPath, [], {
      execArgv: ['--import', 'tsx'],
      stdio: ['pipe', 'pipe', 'pipe', 'ipc'],
    });

    child.on('message', (envelope: {type?: string; data?: unknown}) => {
      if (!envelope || typeof envelope !== 'object') return;
      if (envelope.type === 'progress') {
        const ev = envelope.data as EngineProgressEvent;
        this.emit(`progress:${ev.sessionId}`, ev);
        return;
      }
      if (envelope.type === 'response') {
        const res = envelope.data as EngineResponse;
        const call = this.pending.get(res.requestId);
        if (call) {
          this.pending.delete(res.requestId);
          if (call.sessionId) {
            this.activeSessionRequests.delete(call.sessionId);
          }
          call.resolve(res);
        }
      }
    });

    child.on('exit', (code) => {
      this.child = null;
      for (const [reqId, call] of this.pending.entries()) {
        this.pending.delete(reqId);
        call.reject(new Error(`El proceso del motor finalizó inesperadamente (código ${code ?? 'null'}).`));
      }
    });

    this.child = child;
    return child;
  }

  public async invoke<TResult = unknown>(
    operation: EngineOperationName,
    payload: Record<string, unknown>,
    sessionId?: string,
  ): Promise<TResult> {
    const worker = this.ensureWorker();
    const requestId = crypto.randomUUID();
    const req: EngineRequest = {
      requestId,
      contractVersion: CONTRACT_VERSION,
      operation,
      payload,
      timestamp: new Date().toISOString(),
    };

    if (sessionId) {
      this.activeSessionRequests.set(sessionId, requestId);
    }

    const response = await new Promise<EngineResponse>((resolve, reject) => {
      this.pending.set(requestId, {resolve, reject, sessionId});
      worker.send(req);
    });

    if (!response.ok) {
      const err = new Error(response.error?.message ?? 'Error en el motor de análisis.');
      (err as Error & {code?: string}).code = response.error?.code;
      throw err;
    }

    return response.result as TResult;
  }

  public async cancelSession(sessionId: string): Promise<boolean> {
    const reqId = this.activeSessionRequests.get(sessionId);
    if (!reqId) return false;
    await this.invoke('CancelOperation', {targetRequestId: reqId});
    return true;
  }

  public shutdown(): void {
    if (this.child) {
      this.child.kill();
      this.child = null;
    }
  }
}

export const engineClient = new IsolatedEngineClient();
