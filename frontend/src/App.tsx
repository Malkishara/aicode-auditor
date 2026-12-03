import { useEffect, useState } from "react";
import Home from "./pages/Home";
import Report from "./pages/Report";

type Route = "home" | "report";

function getRoute(): Route {
  return window.location.hash === "#/report" ? "report" : "home";
}

export default function App() {
  const [route, setRoute] = useState<Route>(getRoute);

  useEffect(() => {
    const handleHashChange = () => setRoute(getRoute());
    window.addEventListener("hashchange", handleHashChange);
    return () => window.removeEventListener("hashchange", handleHashChange);
  }, []);

  return route === "report" ? <Report /> : <Home />;
}
