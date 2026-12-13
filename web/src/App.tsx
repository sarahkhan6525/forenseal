import { createContext, useContext, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { SESSION_ENDED, getSession, setSession, type User } from './api';
import Layout from './components/Layout';
import Committee from './pages/Committee';
import DraftPage from './pages/DraftPage';
import Home from './pages/Home';
import Intake from './pages/Intake';
import ItemPage from './pages/ItemPage';
import Items from './pages/Items';
import Log from './pages/Log';
import Login from './pages/Login';
import Register from './pages/Register';
import Report from './pages/Report';
import Trace from './pages/Trace';
import Evaluation from './pages/Evaluation';
import Users from './pages/Users';
import Verifier from './pages/Verifier';
import Welcome from './pages/Welcome';

type Auth = { user: User | null; signIn: (token: string, user: User) => void; signOut: () => void };
const AuthContext = createContext<Auth>({ user: null, signIn: () => {}, signOut: () => {} });
export const useAuth = () => useContext(AuthContext);

export default function App() {
  const loc = useLocation();
  const [user, setUser] = useState<User | null>(getSession()?.user ?? null);
  useEffect(() => {
    const ended = () => setUser(null);
    window.addEventListener(SESSION_ENDED, ended);
    return () => window.removeEventListener(SESSION_ENDED, ended);
  }, []);
  const auth: Auth = {
    user,
    signIn: (token, u) => {
      setSession({ token, user: u });
      setUser(u);
    },
    signOut: () => {
      setSession(null);
      setUser(null);
    },
  };

  return (
    <AuthContext.Provider value={auth}>
      {loc.pathname === '/evaluation' ? (
        // Results and proofs: opened from the start page, no account needed.
        <Evaluation />
      ) : !user ? (
        <Routes>
          <Route path="/" element={<Welcome />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/verify" element={<Verifier standalone />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      ) : (
        <Layout>
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/items" element={<Items />} />
            <Route path="/items/:eid" element={<ItemPage />} />
            <Route path="/items/:eid/report" element={<Report />} />
            <Route path="/intake" element={<Intake />} />
            <Route path="/drafts/:id" element={<DraftPage />} />
            <Route path="/committee" element={<Committee />} />
            <Route path="/verify" element={<Verifier />} />
            <Route path="/log" element={<Log />} />
            <Route path="/trace" element={<Trace />} />
            <Route path="/users" element={<Users />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      )}
    </AuthContext.Provider>
  );
}
