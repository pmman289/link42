import { createRoot } from "react-dom/client";
import "@xyflow/react/dist/style.css";
import App from "./console/App";
import "./styles.css";

createRoot(document.getElementById("root")!).render(<App />);
