import { afterEach, expect, test, vi } from "vitest";
import { getOperatorToken, setOperatorToken, subscribeOperatorToken } from "./operator";

afterEach(() => { localStorage.clear(); sessionStorage.clear(); });

test("token subscriptions notify the same window without credential payloads and can unsubscribe", () => {
  const listener = vi.fn(); const eventListener = vi.fn();
  window.addEventListener("yuvin-operator-token-changed", eventListener);
  const unsubscribe = subscribeOperatorToken(listener);
  setOperatorToken("  protected-secret  ");
  expect(getOperatorToken()).toBe("protected-secret");
  expect(listener).toHaveBeenCalledOnce();
  expect(eventListener.mock.calls[0][0]).toBeInstanceOf(Event);
  expect(eventListener.mock.calls[0][0].detail).toBeUndefined();
  unsubscribe(); setOperatorToken("another-secret");
  expect(listener).toHaveBeenCalledOnce();
  window.removeEventListener("yuvin-operator-token-changed", eventListener);
});

test("storage subscriptions include token changes and clearing but ignore unrelated keys", () => {
  const listener = vi.fn(); const unsubscribe = subscribeOperatorToken(listener);
  window.dispatchEvent(new StorageEvent("storage", { key: "unrelated" }));
  expect(listener).not.toHaveBeenCalled();
  localStorage.setItem("yuvin.operatorToken", "cross-tab-secret");
  window.dispatchEvent(new StorageEvent("storage", { key: "yuvin.operatorToken", storageArea: localStorage }));
  expect(listener).toHaveBeenCalledOnce();
  expect(getOperatorToken()).toBe("cross-tab-secret");
  window.dispatchEvent(new StorageEvent("storage", { key: null }));
  expect(listener).toHaveBeenCalledTimes(2);
  unsubscribe(); window.dispatchEvent(new StorageEvent("storage", { key: null }));
  expect(listener).toHaveBeenCalledTimes(2);
});
