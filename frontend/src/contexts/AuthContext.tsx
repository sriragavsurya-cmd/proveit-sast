// ProveIt-SAST Frontend - Authentication Context.
import { createContext, useContext, useState, useEffect } from "react";
import { api } from "@/services/api";

export interface User {
  id: string;
  username: string;
  role: "admin" | "security-engineer" | "developer" | "auditor";
  token: string;
}

interface AuthContextType {
  user: User | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  isAuthenticated: boolean;
  isLoading: boolean;
  hasRole: (role: string) => boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem("token");
    if (token) {
      api.setToken(token);
      api
        .getProjects()
        .then(() => {
          // Token is valid
        })
        .catch(() => {
          localStorage.removeItem("token");
          setUser(null);
        })
        .finally(() => setIsLoading(false));
    } else {
      setIsLoading(false);
    }
  }, []);

  const login = async (username: string, password: string) => {
    const data = await api.login(username, password);
    const user: User = {
      id: data.user_id,
      username,
      role: data.role,
      token: data.access_token,
    };
    setUser(user);
    localStorage.setItem("token", data.access_token);
    api.setToken(data.access_token);
  };

  const logout = () => {
    setUser(null);
    localStorage.removeItem("token");
    api.setToken("");
  };

  const hasRole = (role: string) => {
    return user?.role === role || user?.role === "admin";
  };

  const value = {
    user,
    login,
    logout,
    isAuthenticated: !!user,
    isLoading,
    hasRole,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
};
