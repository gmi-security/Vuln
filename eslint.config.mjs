import nextVitals from "eslint-config-next/core-web-vitals";
import nextTypescript from "eslint-config-next/typescript";
import { globalIgnores } from "eslint/config";

export default [globalIgnores([".worker-build/**", ".next/**"]), ...nextVitals, ...nextTypescript];
