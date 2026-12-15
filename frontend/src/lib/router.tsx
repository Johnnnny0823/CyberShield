// Thin adapter over react-router that keeps the call sites written for Next.js (href, router.push/replace,
// usePathname) unchanged, so the Vite migration (ADR-046) does not touch page logic.
import { useMemo, type ComponentProps } from "react";
import { Link as RouterLink, useLocation, useNavigate } from "react-router";

export { useParams } from "react-router";

type LinkProps = Omit<ComponentProps<typeof RouterLink>, "to"> & { href: string };

export function Link({ href, ...rest }: LinkProps) {
  return <RouterLink to={href} {...rest} />;
}

export function useRouter() {
  const navigate = useNavigate();
  return useMemo(
    () => ({
      push: (to: string) => void navigate(to),
      replace: (to: string) => void navigate(to, { replace: true }),
    }),
    [navigate],
  );
}

export function usePathname() {
  return useLocation().pathname;
}
