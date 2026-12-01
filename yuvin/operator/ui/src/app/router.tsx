import {
  Children,
  createContext,
  isValidElement,
  type AnchorHTMLAttributes,
  type CSSProperties,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

type NavigateOptions = {
  replace?: boolean;
};

type Navigate = (to: string | number, options?: NavigateOptions) => void;

type RouterValue = {
  pathname: string;
  navigate: Navigate;
  href: (to: string) => string;
};

const RouterContext = createContext<RouterValue | null>(null);
const ParamsContext = createContext<Record<string, string>>({});

function normalizePath(path: string): string {
  const value = path.split(/[?#]/, 1)[0] || "/";
  const leading = value.startsWith("/") ? value : `/${value}`;
  if (leading.length > 1 && leading.endsWith("/")) {
    return leading.slice(0, -1);
  }
  return leading;
}

function joinBasename(basename: string, to: string): string {
  const base = normalizePath(basename);
  const target = normalizePath(to);
  if (base === "/") {
    return target;
  }
  return target === "/" ? base : `${base}${target}`;
}

function stripBasename(pathname: string, basename: string): string {
  const path = normalizePath(pathname);
  const base = normalizePath(basename);
  if (base === "/") {
    return path;
  }
  if (path === base) {
    return "/";
  }
  return path.startsWith(`${base}/`) ? path.slice(base.length) : path;
}

export function BrowserRouter({
  basename = "/",
  children,
}: {
  basename?: string;
  children: ReactNode;
}) {
  const currentPath = useCallback(
    () => stripBasename(window.location.pathname, basename),
    [basename],
  );
  const [pathname, setPathname] = useState(currentPath);

  useEffect(() => {
    const onPopState = () => setPathname(currentPath());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [currentPath]);

  const navigate = useCallback<Navigate>(
    (to, options) => {
      if (typeof to === "number") {
        window.history.go(to);
        return;
      }
      const target = joinBasename(basename, to);
      if (options?.replace) {
        window.history.replaceState({}, "", target);
      } else {
        window.history.pushState({}, "", target);
      }
      setPathname(stripBasename(target, basename));
    },
    [basename],
  );
  const href = useCallback(
    (to: string) => joinBasename(basename, to),
    [basename],
  );
  const value = useMemo(
    () => ({ pathname, navigate, href }),
    [pathname, navigate, href],
  );

  return (
    <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
  );
}

export function MemoryRouter({
  initialEntries = ["/"],
  initialIndex,
  children,
}: {
  initialEntries?: string[];
  initialIndex?: number;
  children: ReactNode;
}) {
  const entries = initialEntries.length ? initialEntries : ["/"];
  const startIndex = Math.min(
    Math.max(initialIndex ?? entries.length - 1, 0),
    entries.length - 1,
  );
  const [stack, setStack] = useState(() => entries.map(normalizePath));
  const [index, setIndex] = useState(startIndex);
  const pathname = stack[index] || "/";

  const navigate = useCallback<Navigate>(
    (to, options) => {
      if (typeof to === "number") {
        setIndex((current) =>
          Math.min(Math.max(current + to, 0), stack.length - 1),
        );
        return;
      }
      const target = normalizePath(to);
      setStack((current) => {
        if (options?.replace) {
          const next = [...current];
          next[index] = target;
          return next;
        }
        return [...current.slice(0, index + 1), target];
      });
      if (!options?.replace) {
        setIndex((current) => current + 1);
      }
    },
    [index, stack.length],
  );
  const href = useCallback((to: string) => normalizePath(to), []);
  const value = useMemo(
    () => ({ pathname, navigate, href }),
    [pathname, navigate, href],
  );

  return (
    <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
  );
}

function useRouter(): RouterValue {
  const router = useContext(RouterContext);
  if (!router) {
    throw new Error("router component must be inside BrowserRouter or MemoryRouter");
  }
  return router;
}

export function useNavigate(): Navigate {
  return useRouter().navigate;
}

export function useParams<
  Params extends Record<string, string | undefined> = Record<string, string>,
>(): Params {
  return useContext(ParamsContext) as Params;
}

type RouteProps = {
  path: string;
  element: ReactElement | null;
};

export function Route(_props: RouteProps) {
  return null;
}

function matchRoute(
  pattern: string,
  pathname: string,
): Record<string, string> | null {
  const patternParts = normalizePath(pattern).split("/").filter(Boolean);
  const pathParts = normalizePath(pathname).split("/").filter(Boolean);
  if (
    patternParts.length !== pathParts.length
    && patternParts[patternParts.length - 1] !== "*"
  ) {
    return null;
  }
  const params: Record<string, string> = {};
  for (let index = 0; index < patternParts.length; index += 1) {
    const expected = patternParts[index];
    const actual = pathParts[index];
    if (expected === "*") {
      params["*"] = pathParts.slice(index).join("/");
      return params;
    }
    if (actual === undefined) {
      return null;
    }
    if (expected.startsWith(":")) {
      try {
        params[expected.slice(1)] = decodeURIComponent(actual);
      } catch {
        return null;
      }
      continue;
    }
    if (expected !== actual) {
      return null;
    }
  }
  return params;
}

export function Routes({ children }: { children: ReactNode }) {
  const { pathname } = useRouter();
  for (const child of Children.toArray(children)) {
    if (!isValidElement<RouteProps>(child)) {
      continue;
    }
    const params = matchRoute(child.props.path, pathname);
    if (params !== null) {
      return (
        <ParamsContext.Provider value={params}>
          {child.props.element}
        </ParamsContext.Provider>
      );
    }
  }
  return null;
}

type LinkProps = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & {
  to: string;
};

export function Link({ to, onClick, ...props }: LinkProps) {
  const { navigate, href } = useRouter();
  const handleClick = (event: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(event);
    if (
      event.defaultPrevented
      || event.button !== 0
      || event.metaKey
      || event.ctrlKey
      || event.shiftKey
      || event.altKey
      || props.target === "_blank"
    ) {
      return;
    }
    event.preventDefault();
    navigate(to);
  };
  return <a {...props} href={href(to)} onClick={handleClick} />;
}

type ActiveState = { isActive: boolean };
type NavLinkProps = Omit<LinkProps, "className" | "style"> & {
  end?: boolean;
  className?: string | ((state: ActiveState) => string);
  style?: CSSProperties | ((state: ActiveState) => CSSProperties);
};

export function NavLink({
  to,
  end = false,
  className,
  style,
  ...props
}: NavLinkProps) {
  const { pathname } = useRouter();
  const target = normalizePath(to);
  const current = normalizePath(pathname);
  const isActive =
    current === target || (!end && current.startsWith(`${target}/`));
  const resolvedClassName =
    typeof className === "function" ? className({ isActive }) : className;
  const activeClassName = [
    resolvedClassName,
    isActive ? "active" : "",
  ].filter(Boolean).join(" ");
  const resolvedStyle =
    typeof style === "function" ? style({ isActive }) : style;
  return (
    <Link
      {...props}
      to={to}
      className={activeClassName || undefined}
      style={resolvedStyle}
      aria-current={isActive ? "page" : undefined}
    />
  );
}
