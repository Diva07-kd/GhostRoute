import { AttackPath, SecuritySession, EvidencePacket } from '../types'

export const mockAttackPaths: AttackPath[] = [
  {
    path_id: "rt-992a",
    route_rank: 1,
    confidence_score: 0.994,
    business_impact: "CRITICAL",
    reason_for_ranking: "Active Directory compromise vector targeting Primary Domain Controller CORP-DC-01.",
    explanation_narrative: "Anomalous remote logon onto host WKSTN-0242 was detected from external source IP, followed by LSASS memory credential dump using mimikatz. The dumped credentials were then used to perform administrative remote execution onto CORP-DC-01 via PsExec, installing a persistent service.",
    hops: [
      {
        hop_index: 0,
        timestamp: "2026-07-23T10:04:00Z",
        source_host: "External-IP",
        target_host: "WKSTN-0242",
        event_type: "logon",
        technique_id: "T1021.001",
        technique_name: "Remote Desktop Protocol",
        rule_id: "33c2d5e6",
        rule_title: "RDP Remote Desktop Execution",
        confidence_score: 0.95,
        anomaly_score: 0.82
      },
      {
        hop_index: 1,
        timestamp: "2026-07-23T10:04:45Z",
        source_host: "WKSTN-0242",
        target_host: "WKSTN-0242",
        event_type: "process_create",
        technique_id: "T1003.001",
        technique_name: "LSASS Memory Credential Dumping",
        rule_id: "d178ba99",
        rule_title: "LSASS Process Access",
        confidence_score: 0.98,
        anomaly_score: 0.95,
        command_line: "mimikatz.exe privilege::debug sekurlsa::logonpasswords"
      },
      {
        hop_index: 2,
        timestamp: "2026-07-23T10:06:15Z",
        source_host: "WKSTN-0242",
        target_host: "CORP-DC-01",
        event_type: "logon",
        technique_id: "T1021.002",
        technique_name: "SMB/Windows Admin Shares",
        rule_id: "44d3e6f7",
        rule_title: "Pass-The-Hash NTLM Authentication",
        confidence_score: 0.99,
        anomaly_score: 0.88
      },
      {
        hop_index: 3,
        timestamp: "2026-07-23T10:06:45Z",
        source_host: "CORP-DC-01",
        target_host: "CORP-DC-01",
        event_type: "service_install",
        technique_id: "T1543.003",
        technique_name: "Windows Service Remote Execution",
        rule_id: "55222222",
        rule_title: "PsExec Service Installation Event",
        confidence_score: 0.994,
        anomaly_score: 0.99,
        command_line: "psexecsvc.exe -d cmd.exe"
      }
    ]
  },
  {
    path_id: "rt-041x",
    route_rank: 2,
    confidence_score: 0.920,
    business_impact: "HIGH",
    reason_for_ranking: "Lateral movement targeting production database server CORP-SQL-PROD-01 via Kerberoasting.",
    explanation_narrative: "Kerberoasting ticket requests generated from WKSTN-0012 targeting service account key. Subsequent logon onto the DB server followed by SQL backup command execution.",
    hops: [
      {
        hop_index: 0,
        timestamp: "2026-07-23T09:45:00Z",
        source_host: "WKSTN-0012",
        target_host: "CORP-DC-01",
        event_type: "kerberos_auth",
        technique_id: "T1558.003",
        technique_name: "Kerberoasting",
        rule_id: "c382a991",
        rule_title: "Kerberoasting Ticket Request Indicator",
        confidence_score: 0.89,
        anomaly_score: 0.74
      },
      {
        hop_index: 1,
        timestamp: "2026-07-23T09:47:12Z",
        source_host: "WKSTN-0012",
        target_host: "CORP-SQL-PROD-01",
        event_type: "logon",
        technique_id: "T1021.002",
        technique_name: "SMB/Windows Admin Shares",
        rule_id: "44d3e6f7",
        rule_title: "Admin Network Logon",
        confidence_score: 0.92,
        anomaly_score: 0.81
      }
    ]
  }
];

export const mockSessions: SecuritySession[] = [
  {
    session_id: "sess-0982",
    src_entity: "WKSTN-0242",
    dst_entity: "CORP-DC-01",
    start_time: "2026-07-23T10:04:00Z",
    end_time: "2026-07-23T10:06:15Z",
    event_count: 8,
    events: []
  },
  {
    session_id: "sess-0985",
    src_entity: "CORP-DC-01",
    start_time: "2026-07-23T10:06:45Z",
    end_time: "2026-07-23T10:08:00Z",
    event_count: 4,
    events: []
  }
];

export const mockEvidence: EvidencePacket[] = [
  {
    event_id: "ev-01",
    timestamp: "2026-07-23T10:04:45Z",
    source_type: "goad",
    src_entity: "WKSTN-0242",
    dst_entity: null,
    event_type: "process_create",
    technique_label: "T1003.001",
    rule_matches: ["d178ba99 - LSASS Process Access"],
    reliability_score: 0.95
  },
  {
    event_id: "ev-02",
    timestamp: "2026-07-23T10:06:45Z",
    source_type: "goad",
    src_entity: "CORP-DC-01",
    dst_entity: null,
    event_type: "service_install",
    technique_label: "T1543.003",
    rule_matches: ["55222222 - PsExec Service Installation Event"],
    reliability_score: 0.99
  }
];
