// api-types.ts — shared TypeScript types for AI Traffic Classifier API responses

export interface LiveRow {
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: string;
  dst_port: string;
  protocol: string;
  packet_count: string;
  total_bytes: string;
  flow_duration_ms: string;
  prediction: string;
  confidence: string;
  action_taken: string;
}

export interface LiveResponse {
  rows: LiveRow[];
  total: number;
}

export type SSESnapshot = {
  type: "snapshot";
  rows: LiveRow[];
};

export type SSEAppend = {
  type: "append";
  rows: LiveRow[];
};

export type SSEError = {
  type: "error";
  message: string;
};

export type SSEEvent = SSESnapshot | SSEAppend | SSEError;

export interface BatchRow {
  [key: string]: string | number;
}

export interface BatchResponse {
  rows: BatchRow[];
  total: number;
  distribution: Record<string, number>;
  filename: string;
}

export interface PerformanceResponse {
  confusion_matrix: string | null;
  feature_importance: string | null;
  model_comparison: string | null;
  roc_curve: string | null;
  correlation_matrix: string | null;
}

export interface StatusResponse {
  status: string;
  log_exists: boolean;
  row_count: number;
  log_path: string;
}
