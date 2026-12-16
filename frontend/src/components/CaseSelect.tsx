import { Ref } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Case } from "../types";
import { ErrorNote, useLoad } from "./ui";

/** Choice of a case: evidence always belongs to one. */
export function CaseSelect({
  value,
  onChange,
  except,
  label = "Dossier",
  ref,
}: {
  value: string;
  onChange: (id: string) => void;
  /** Case left out of the list. */
  except?: number;
  label?: string;
  ref?: Ref<HTMLSelectElement>;
}) {
  const { data, error } = useLoad(() => api.get<Case[]>("/cases"), []);
  const cases = data?.filter((c) => c.state === "ready" && c.id !== except);
  return (
    <label className="field">
      {label}
      {/* An id that is not offered (deleted case, conversion) shows as no choice. */}
      <select ref={ref} required value={cases?.some((c) => String(c.id) === value) ? value : ""} onChange={(e) => onChange(e.target.value)}>
        <option value="" disabled>
          Choisir un dossier
        </option>
        {cases?.map((c) => (
          <option key={c.id} value={c.id}>
            {c.name}
            {c.status === "closed" && " (clos)"}
          </option>
        ))}
      </select>
      {cases?.length === 0 && (
        <span className="hint">
          Aucun {except ? "autre " : ""}dossier disponible. <Link to="/cases">Créer un dossier</Link>
        </span>
      )}
      <ErrorNote error={error} />
    </label>
  );
}
