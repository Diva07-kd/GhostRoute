import React from 'react'
import { Database, Clock, Calendar, ArrowRight, Info } from 'lucide-react'
import { useStore } from '../services/store'

interface SecuritySession {
  session_id: string;
  src_entity: string;
  dst_entity?: string;
  start_time: string;
  end_time: string;
  event_count: number;
}

const DEFAULT_SESSIONS: SecuritySession[] = [
  {
    session_id: 'SES-DC02$-U20-10:26',
    src_entity: 'DC02$',
    dst_entity: 'U20 (Domain Admin)',
    start_time: '2024-02-20T10:26:40Z',
    end_time: '2024-02-20T10:26:40Z',
    event_count: 3
  },
  {
    session_id: 'SES-U20-MEEREEN.essos.local-10:28',
    src_entity: 'U20 (Domain Admin)',
    dst_entity: 'MEEREEN.essos.local',
    start_time: '2024-02-20T10:28:21Z',
    end_time: '2024-02-20T10:28:21Z',
    event_count: 5
  },
  {
    session_id: 'SES-WINTERFELL-jon.snow-10:18',
    src_entity: 'WINTERFELL',
    dst_entity: 'jon.snow',
    start_time: '2024-02-20T10:18:45Z',
    end_time: '2024-02-20T10:18:45Z',
    event_count: 2
  },
  {
    session_id: 'SES-jon.snow-CASTLEROCK-10:22',
    src_entity: 'jon.snow',
    dst_entity: 'CASTLEROCK',
    start_time: '2024-02-20T10:22:10Z',
    end_time: '2024-02-20T10:22:10Z',
    event_count: 4
  },
  {
    session_id: 'SES-MEEREEN-DC01.sevenkingdoms.local-10:28',
    src_entity: 'MEEREEN.essos.local',
    dst_entity: 'DC01.sevenkingdoms.local',
    start_time: '2024-02-20T10:28:21Z',
    end_time: '2024-02-20T10:28:21Z',
    event_count: 6
  }
];

export const SecuritySessions: React.FC = () => {
  const { activeInvestigation } = useStore();

  const getSessions = (): SecuritySession[] => {
    if (activeInvestigation && activeInvestigation.hops && activeInvestigation.hops.length > 0) {
      return activeInvestigation.hops.map((hop) => {
        const timeStr = hop.timestamp.substring(11, 16);
        return {
          session_id: `SES-${hop.source_host}-${hop.target_host}-${timeStr}`,
          src_entity: hop.source_host,
          dst_entity: hop.target_host,
          start_time: hop.timestamp,
          end_time: hop.timestamp,
          event_count: hop.rule_title ? 2 : 1
        };
      });
    }
    return DEFAULT_SESSIONS;
  };

  const sessions = getSessions();

  return (
    <div className="p-6 md:p-8 flex flex-col h-full overflow-y-auto bg-slate-200/60 text-slate-900 font-sans scrollbar-thin scrollbar-thumb-slate-300">
      <div className="mb-6 flex justify-between items-center border-b border-slate-300 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-purple-800 font-mono mb-1 font-bold">
            <Database className="w-4 h-4 text-purple-700" />
            <span>SECURITY SESSION CORRELATION ENGINE</span>
          </div>
          <h2 className="text-xl font-black text-slate-900 tracking-tight">Security Sessions</h2>
          <p className="text-xs text-slate-600 font-bold mt-1">Partitioned chronological session sequences representing correlated user/host activities</p>
        </div>
        {activeInvestigation && (
          <span className="px-3 py-1 bg-purple-100 border border-purple-300 text-purple-900 text-xs font-mono rounded-lg font-extrabold uppercase shadow-xs">
            Active: {activeInvestigation.path_id}
          </span>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4">
        {sessions.map((session) => (
          <div 
            key={session.session_id} 
            className="bg-slate-100 border border-slate-300 hover:border-purple-500 transition-all rounded-xl p-5 flex flex-col gap-4 shadow-xs"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Database className="w-5 h-5 text-purple-700" />
                <span className="font-mono text-sm font-black text-slate-900">{session.session_id}</span>
              </div>
              <span className="px-2.5 py-0.5 bg-emerald-100 border border-emerald-300 rounded text-emerald-900 text-[10px] font-mono font-extrabold">
                Active Session
              </span>
            </div>

            <div className="flex items-center justify-between text-xs border-b border-slate-200 pb-4">
              <div className="space-y-1">
                <span className="text-[10px] text-slate-600 block font-bold">SOURCE ENTITY</span>
                <span className="font-mono text-slate-900 font-black text-sm">{session.src_entity}</span>
              </div>

              {session.dst_entity && (
                <>
                  <ArrowRight className="w-5 h-5 text-purple-700" />
                  <div className="space-y-1 text-right">
                    <span className="text-[10px] text-slate-600 block font-bold">DESTINATION ENTITY</span>
                    <span className="font-mono text-purple-900 font-black text-sm">{session.dst_entity}</span>
                  </div>
                </>
              )}
            </div>

            <div className="grid grid-cols-2 gap-4 text-xs font-mono">
              <div className="flex items-center gap-2 text-slate-800 font-bold">
                <Clock className="w-4 h-4 text-slate-500" />
                <span>Start: <strong className="text-slate-900">{session.start_time}</strong></span>
              </div>
              <div className="flex items-center gap-2 text-slate-800 font-bold">
                <Calendar className="w-4 h-4 text-slate-500" />
                <span>End: <strong className="text-slate-900">{session.end_time}</strong></span>
              </div>
            </div>

            <div className="flex justify-between items-center text-[10px] font-mono text-slate-600 font-bold border-t border-slate-200 pt-3">
              <span>Event count: <strong className="text-purple-800">{session.event_count} records</strong></span>
              <span>Temporal gap window: 5 min</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
