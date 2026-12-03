import { useEffect, useRef, useState } from 'react';
import type { Core, ElementDefinition } from 'cytoscape';

interface RiskPathProps {
  pathId: string;
  historyCount: number;
  recommendation: string;
  decision?: string;
}

export function RiskPathGraph({ pathId, historyCount, recommendation, decision }: RiskPathProps) {
  const container = useRef<HTMLDivElement>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    const host = container.current;
    if (!host) return;
    let disposed = false;
    let graph: Core | undefined;
    let observer: ResizeObserver | undefined;

    async function draw(host: HTMLDivElement) {
      const { default: cytoscape } = await import('cytoscape');
      if (disposed) return;
      const elements: ElementDefinition[] = [];
      const middle = historyCount * 33;
      for (let index = 0; index <= historyCount; index++) {
        const current = index === historyCount;
        const id = current ? 'current' : `history-${index}`;
        const label = current ? '이번 요청' : `과거 근거 ${index + 1}`;
        elements.push(
          { data: { id, label }, classes: current ? 'current' : 'history', position: { x: 0, y: index * 66 } },
          { data: { id: `edge-${id}`, source: id, target: 'finding' } },
        );
      }
      elements.push({
        data: { id: 'finding', label: recommendation },
        classes: 'finding',
        position: { x: 178, y: decision ? middle - 34 : middle },
      });
      if (decision) {
        elements.push(
          { data: { id: 'decision', label: `정책 판정 · ${decision}` }, classes: 'decision', position: { x: 178, y: middle + 44 } },
          { data: { id: 'policy-link', source: 'finding', target: 'decision' }, classes: 'associated' },
        );
      }

      const cy = cytoscape({
        container: host, elements,
        layout: { name: 'preset', padding: 14 },
        autoungrabify: true, autounselectify: true, boxSelectionEnabled: false,
        userZoomingEnabled: false, userPanningEnabled: false,
        style: [
          { selector: 'node', style: {
            label: 'data(label)', shape: 'round-rectangle', width: 125, height: 40,
            'background-color': '#edf4f1', 'border-width': 1, 'border-color': '#93aca1',
            color: '#163d30', 'font-family': 'system-ui, sans-serif', 'font-size': 13,
            'text-valign': 'center', 'text-halign': 'center', 'text-wrap': 'wrap', 'text-max-width': '112px',
          } },
          { selector: '.current', style: { 'background-color': '#cee7dc' } },
          { selector: '.finding', style: { 'background-color': '#f7e9cf', 'border-color': '#bda068', color: '#53401c' } },
          { selector: '.decision', style: { 'background-color': '#204e3f', 'border-color': '#204e3f', color: '#ffffff' } },
          { selector: 'edge', style: {
            width: 1.7, 'curve-style': 'bezier', 'line-color': '#718b7e',
            'target-arrow-shape': 'triangle', 'target-arrow-color': '#718b7e',
          } },
          { selector: '.associated', style: { 'line-style': 'dashed', 'target-arrow-shape': 'none' } },
        ],
      });
      graph = cy;
      cy.on('tap', 'node', event => {
        document.getElementById(`${pathId}-${event.target.id()}`)?.focus();
      });
      observer = new ResizeObserver(() => {
        if (host.clientWidth && host.clientHeight) {
          cy.resize();
          cy.fit(undefined, 14);
        }
      });
      observer.observe(host);
      setUnavailable(false);
    }

    void draw(host).catch(() => { if (!disposed) setUnavailable(true); });
    return () => {
      disposed = true;
      observer?.disconnect();
      graph?.destroy();
    };
  }, [pathId, historyCount, recommendation, decision]);

  // The focusable text below supplies the same evidence and history links to keyboard and screen reader users.
  return <div ref={container} aria-hidden="true" hidden={unavailable}
    className="mb-3 w-full min-w-0 overflow-hidden rounded-lg border border-solid border-[#d4dfd8] bg-white"
    style={{ height: Math.max(145, Math.min(480, (historyCount + 1) * 66 + 26)) }} />;
}
