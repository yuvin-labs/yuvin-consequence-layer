const KEY = "yuvin.operator";
const TOKEN_KEY = "yuvin.operatorToken";
const TOKEN_CHANGED = "yuvin-operator-token-changed";

export function getOperator(): string {
  return (localStorage.getItem(KEY) ?? "").trim();
}

export function setOperator(name: string): void {
  localStorage.setItem(KEY, name.trim());
}

export function getOperatorToken(): string {
  return (sessionStorage.getItem(TOKEN_KEY) ?? localStorage.getItem(TOKEN_KEY) ?? "").trim();
}

export function setOperatorToken(token: string, persist = false): void {
  const normalized = token.trim();
  sessionStorage.setItem(TOKEN_KEY, normalized);
  if (persist) localStorage.setItem(TOKEN_KEY, normalized);
  if (!persist) localStorage.removeItem(TOKEN_KEY);
  window.dispatchEvent(new Event(TOKEN_CHANGED));
}

/** Notifications carry no credentials; subscribers read their current local scope. */
export function subscribeOperatorToken(onChange: () => void): () => void {
  const onStorage = (event: StorageEvent) => {
    if (event.key === null || event.key === TOKEN_KEY) onChange();
  };
  window.addEventListener(TOKEN_CHANGED, onChange);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(TOKEN_CHANGED, onChange);
    window.removeEventListener("storage", onStorage);
  };
}
