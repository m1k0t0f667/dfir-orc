import { useState } from "react";
import { api } from "../api";
import { useCan } from "../workspace";
import { RuleSummary, Suppression } from "../types";
import { ErrorNote, Modal, engineLabel, fmtDate, useAction, useConfirm } from "./ui";

/** Hides a noisy rule, now and in future analyses (ADR 0010). No data is deleted. */
export function SuppressDialog({
  r,
  caseId,
  host: initialHost,
  onClose,
  onDone,
}: {
  r: Pick<RuleSummary, "rule" | "engine">;
  caseId: number | null;
  host: string;
  onClose: () => void;
  /** With the number of the new rule, to undo it. */
  onDone: (id: number) => void;
}) {
  const can = useCan();
  const [global, setGlobal] = useState(!caseId);
  const [host, setHost] = useState("");
  const [contains, setContains] = useState("");
  const [reason, setReason] = useState("");
  const act = useAction();
  return (
    <Modal
      title="Masquer une règle bruyante"
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={act.busy || !reason.trim() || (global && !can("global.write"))}
          onClick={() =>
            act
              .run(() =>
                api.post<{ id: number }>("/suppressions", {
                  case_id: global ? null : caseId,
                  engine: r.engine,
                  rule_title: r.rule,
                  host,
                  target_contains: contains,
                  reason,
                }),
              )
              .then((x) => x && onDone(x.id))
          }
        >
          Masquer la règle
        </button>
      }
    >
      <div className="stack">
        <p>
          Les détections de « <b>{r.rule}</b> » ({engineLabel[r.engine] ?? r.engine}) seront masquées, <b>y compris celles des analyses futures</b>.
          Elles restent consultables avec le filtre « Masquées ». Une détection déjà qualifiée garde son statut.
        </p>
        {caseId ? (
          <label className="check">
            <input type="checkbox" checked={global} disabled={!can("global.write")} onChange={(e) => setGlobal(e.target.checked)} />
            Sur toute la plateforme (tous les dossiers){!can("global.write") && " — réservé aux administrateurs"}
          </label>
        ) : (
          <div className="notice warn small">
            Cette collecte n'est rattachée à aucun dossier : la règle sera masquée sur toute la plateforme
            {!can("global.write") && " et demande un compte administrateur"}.
          </div>
        )}
        <label className="field">
          Seulement sur la machine (facultatif)
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder={initialHost || "nom tel qu'affiché dans la détection"} />
        </label>
        <label className="field">
          Seulement si la cible contient (facultatif)
          <input value={contains} onChange={(e) => setContains(e.target.value)} placeholder="ex. C:\\Program Files\\Agent\\" />
        </label>
        <label className="field">
          Raison (obligatoire, visible de tous)
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ex. agent de sauvegarde légitime" />
        </label>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

export function SuppressionList({ items, onChange }: { items: Suppression[]; onChange: () => void }) {
  const confirm = useConfirm();
  const can = useCan();
  const act = useAction();
  if (items.length === 0) return <p className="muted small">Aucune règle masquée.</p>;
  return (
    <div className="table-wrap">
      <ErrorNote error={act.error} />
      <table>
        <thead>
          <tr>
            <th>Règle</th>
            <th>Portée</th>
            <th>Conditions</th>
            <th>Raison</th>
            <th className="num">Masquées</th>
            <th>Créée</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.id}>
              <td>
                {s.rule_title}
                <div className="muted small">{engineLabel[s.engine] ?? s.engine}</div>
              </td>
              <td>{s.case_id ? s.case_name : <span className="badge warn">Plateforme</span>}</td>
              <td className="small">
                {s.host && <div>machine = {s.host}</div>}
                {s.target_contains && <div>cible contient « {s.target_contains} »</div>}
                {!s.host && !s.target_contains && "—"}
              </td>
              <td>{s.reason}</td>
              <td className="num">{s.matches.toLocaleString("fr-FR")}</td>
              <td className="nowrap small">
                {fmtDate(s.created_at)}
                <div className="muted">{s.created_by}</div>
              </td>
              <td>
                {(s.case_id ? can("findings.triage", s.case_id) : can("global.write")) && (
                  <button
                    className="small"
                    disabled={act.busy}
                    onClick={() =>
                      confirm({ title: "Réactiver cette règle ?", text: "Ses détections réapparaîtront comme « à traiter ».", action: "Réactiver" }, () => act.run(() => api.del(`/suppressions/${s.id}`)).then(onChange))
                    }
                  >
                    Réactiver
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
