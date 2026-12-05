export interface WarpOptions {
  /** Command that starts the daemon. Defaults to WARPD_BIN or "warpd". */
  command?: string[];
  dataDir?: string;
  /** Serve the HTTP proxy as well as SOCKS5. Default true. */
  http?: boolean;
  allowRemote?: boolean;
  license?: string;
  endpoints?: string[];
  mtu?: number;
  debug?: boolean;
  /** Extra flags appended to "warpd run". */
  args?: string[];
  env?: Record<string, string>;
  startupTimeoutMs?: number;
  onLog?: (line: string, stream: "stdout" | "stderr") => void;
}

export interface WarpInfo {
  pid: number;
  protocol: number;
  version: string;
  socks: string;
  http: string | null;
  control: string;
  token: string;
  dataDir: string | null;
  startedAt: string | null;
}

export interface WarpStats {
  pid: number;
  version: string;
  socks: string;
  http: string | null;
  control: string;
  uptime: string;
  endpoint: string;
  activeConns: number;
  txBytes: number;
  rxBytes: number;
  rotations: number;
  failedRotations: number;
  recentEgress: string[];
  usedEgress: string[];
}

export interface Rotation {
  old: string;
  next: string;
}

export declare class WarpError extends Error {}

export declare function defaultDataDir(env?: Record<string, string | undefined>): string;

export declare class Warp {
  constructor(options?: WarpOptions);
  static launch(options?: WarpOptions): Promise<Warp>;
  static attach(control: string, token: string): Promise<Warp>;
  static fromState(dataDir?: string): Promise<Warp>;
  start(): Promise<WarpInfo>;
  stop(): Promise<void>;
  shutdown(): Promise<void>;
  detach(): void;
  readonly info: WarpInfo | null;
  readonly socksUrl: string;
  readonly httpUrl: string | null;
  env(): Record<string, string>;
  stats(): Promise<WarpStats>;
  rotate(): Promise<Rotation>;
  egress(): Promise<string>;
}

export default Warp;
