import React, { useEffect, useState } from 'react';
import api from '../services/api';
import { CircleDashed, ShieldAlert, ShieldCheck } from 'lucide-react';

const STATUS = {
  supported: { label: 'Supported', color: 'text-emerald-400', Icon: ShieldCheck },
  partly: { label: 'Partly', color: 'text-amber-400', Icon: CircleDashed },
  'not met': { label: 'Not met', color: 'text-rose-400', Icon: ShieldAlert },
};

export default function GrcView() {
  const [matrix, setMatrix] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchMatrix = async () => {
    try {
      const res = await api.get('/grc/matrix');
      setMatrix(res.data);
    } catch (err) {
      console.error('Failed to load GRC matrix', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchMatrix();
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-slate-100">GRC & Regulatory Compliance Mapping</h2>
        <p className="text-xs text-slate-400 mt-0.5">Which controls BankShield helps with, and what is missing. This is not proof of compliance.</p>
      </div>

      <div className="grid grid-cols-1 gap-4">
        {matrix.map((item) => {
          const { label, color, Icon } = STATUS[item.status];
          return (
          <div key={`${item.framework} ${item.control_id}`} className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex items-center space-x-3">
                <span className="px-2.5 py-1 rounded bg-sky-950 border border-sky-800 text-sky-300 font-mono text-xs font-bold">
                  {item.framework}
                </span>
                <span className="font-mono text-xs font-bold text-amber-400">{item.control_id}</span>
                <h3 className="text-sm font-bold text-slate-100">{item.name}</h3>
              </div>
              <div className={`flex shrink-0 items-center space-x-1.5 text-xs font-medium ${color}`}>
                <Icon className="h-4 w-4" />
                <span>{label}</span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4 text-xs">
              <div>
                <span className="text-[10px] uppercase font-semibold text-slate-500 tracking-wider block mb-1">
                  What BankShield does
                </span>
                <p className="text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-800/80">
                  {item.mechanism}
                </p>
                {item.rules.length > 0 && (
                  <>
                    <span className="text-[10px] uppercase font-semibold text-slate-500 tracking-wider block mt-3 mb-1">
                      Detection rules
                    </span>
                    <p className="font-mono text-sky-400 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-800/80">
                      {item.rules.join(', ')}
                    </p>
                  </>
                )}
              </div>

              <div>
                <span className="text-[10px] uppercase font-semibold text-slate-500 tracking-wider block mb-1">
                  What is missing
                </span>
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800/80 text-slate-300 leading-relaxed">
                  {item.gap || 'Nothing known'}
                </div>
              </div>
            </div>
          </div>
          );
        })}
      </div>
    </div>
  );
}
