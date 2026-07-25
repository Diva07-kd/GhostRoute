import { AttackPath, SecuritySession, EvidencePacket } from '../types'

const BASE_URL = 'http://localhost:8000'

export async function fetchDashboardStats(): Promise<any> {
  const res = await fetch(`${BASE_URL}/dashboard`);
  if (!res.ok) throw new Error('Failed to fetch dashboard stats');
  return res.json();
}

export async function fetchPaths(page = 1, pageSize = 50): Promise<any> {
  const res = await fetch(`${BASE_URL}/paths?page=${page}&page_size=${pageSize}`);
  if (!res.ok) throw new Error('Failed to fetch attack paths');
  return res.json();
}

export async function fetchPathDetails(pathId: string): Promise<any> {
  const res = await fetch(`${BASE_URL}/evidence/${pathId}`);
  if (!res.ok) throw new Error(`Failed to fetch details for path ${pathId}`);
  return res.json();
}

export async function fetchGraph(): Promise<any> {
  const res = await fetch(`${BASE_URL}/graph`);
  if (!res.ok) throw new Error('Failed to fetch topology graph');
  return res.json();
}

export async function uploadTelemetry(file: File, sourceType: string): Promise<any> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('source_type', sourceType);

  const res = await fetch(`${BASE_URL}/upload`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Upload failed' }));
    throw new Error(err.detail || 'Upload failed');
  }
  return res.json();
}

export async function fetchMitreMatrix(): Promise<any> {
  const res = await fetch(`${BASE_URL}/mitre-matrix`);
  if (!res.ok) throw new Error('Failed to fetch MITRE matrix');
  return res.json();
}

export async function fetchSoarHistory(): Promise<any> {
  const res = await fetch(`${BASE_URL}/soar-history`);
  if (!res.ok) throw new Error('Failed to fetch SOAR history');
  return res.json();
}

export async function fetchEvidence(page = 1, pageSize = 50): Promise<any> {
  const res = await fetch(`${BASE_URL}/evidence?page=${page}&page_size=${pageSize}`);
  if (!res.ok) throw new Error('Failed to fetch evidence');
  return res.json();
}

export async function fetchModels(): Promise<any> {
  const res = await fetch(`${BASE_URL}/models`);
  if (!res.ok) throw new Error('Failed to fetch models metadata');
  return res.json();
}
