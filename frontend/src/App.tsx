import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";

import { getMe } from "./api/cyberhunter";
import { Shell } from "./components/Shell";
import { useSocStream } from "./hooks/useSocStream";
import { DashboardPage } from "./pages/DashboardPage";
import { LoginPage } from "./pages/LoginPage";
import { useAuthStore } from "./store/auth";

export function App() {
  const token = useAuthStore((state) => state.token);
  const setUser = useAuthStore((state) => state.setUser);
  const clearSession = useAuthStore((state) => state.clearSession);
  const stream = useSocStream();

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: getMe,
    enabled: Boolean(token)
  });

  useEffect(() => {
    if (meQuery.data) {
      setUser(meQuery.data);
    }
  }, [meQuery.data, setUser]);

  useEffect(() => {
    if (meQuery.isError) {
      clearSession();
    }
  }, [meQuery.isError, clearSession]);

  if (!token) {
    return <LoginPage />;
  }

  return (
    <Shell stream={stream}>
      <DashboardPage stream={stream} />
    </Shell>
  );
}
