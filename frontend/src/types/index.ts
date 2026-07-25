export interface PathHop {
  hop_index: number;
  timestamp: string;
  source_host: string;
  target_host: string;
  event_type: string;
  technique_id: string | null;
  technique_name: string | null;
  rule_id: string | null;
  rule_title: string | null;
  confidence_score: number;
  anomaly_score: number;
  command_line?: string;
}

export interface AttackPath {
  path_id: string;
  hops: PathHop[];
  confidence_score: number;
  business_impact: string;
  route_rank?: number;
  reason_for_ranking?: string;
  explanation_narrative?: string;
}

export interface SecuritySession {
  session_id: string;
  src_entity: string;
  dst_entity?: string;
  start_time: string;
  end_time: string;
  event_count: number;
  events: any[];
}

export interface EvidencePacket {
  event_id: string;
  timestamp: string;
  source_type: string;
  src_entity: string;
  dst_entity: string | null;
  event_type: string;
  technique_label: string | null;
  rule_matches: string[];
  reliability_score: number;
}
