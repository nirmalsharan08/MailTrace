import axios from "axios";

export const api = axios.create({
  baseURL: "",
  timeout: 30000,
});

export interface HealthResponse {
  status: string;
  app: string;
  version: string;
  offline_mode?: boolean;
}

export async function getHealth(): Promise<HealthResponse> {
  const {data} = await api.get<HealthResponse>("/api/health");
  return data;
}