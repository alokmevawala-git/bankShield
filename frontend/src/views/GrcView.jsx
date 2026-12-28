import { useEffect, useState } from 'react';
import api from '../services/api';
import { Badge, PageHead } from '../components/ui';
import { ruleName } from '../lib/chain';

const STATUS = {
  supported: { label: 'Supported', tone: 'ok' },
  partly: { label: 'Partly', tone: 'warn' },
  'not met': { label: 'Not met', tone: 'danger' },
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

  const frameworks = [...new Set(matrix.map((item) => item.framework))];

  return (
    <div className="space-y-8">
      <PageHead title="Compliance" text="Which controls BankShield helps with, and what is missing. This is not proof of compliance." />
      {!matrix.length && <p className="text-muted">{loading ? 'Loading...' : 'The controls could not be loaded.'}</p>}

      {frameworks.map((framework) => (
        <section key={framework}>
          <h2 className="title mb-3">{framework}</h2>
          <div className="card divide-y divide-line">
            {matrix.filter((item) => item.framework === framework).map((item) => (
              <article key={item.control_id} className="p-5">
                <div className="flex items-start justify-between gap-4 mb-3">
                  <h3 className="font-semibold"><span className="mr-2 font-normal text-muted">{item.control_id}</span>{item.name}</h3>
                  <Badge tone={STATUS[item.status].tone}>{STATUS[item.status].label}</Badge>
                </div>
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-4 text-soft">
                  <div>
                    <dt className="text-muted">What BankShield does</dt>
                    <dd>{item.mechanism}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">What is missing</dt>
                    <dd>{item.gap || 'Nothing known'}</dd>
                  </div>
                  {item.rules.length > 0 && (
                    <div className="md:col-span-2">
                      <dt className="text-muted">Detection rules</dt>
                      <dd className="break-words">{item.rules.map(ruleName).join(', ')}</dd>
                    </div>
                  )}
                </dl>
              </article>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
