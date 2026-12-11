import metadata from "../../fixtures/RUN-SYN-204/metadata.json";
import electron from "../../fixtures/RUN-SYN-204/profiles/electron-temperature.json";
import ion from "../../fixtures/RUN-SYN-204/profiles/ion-temperature.json";
import density from "../../fixtures/RUN-SYN-204/profiles/electron-density.json";
import type { Archive } from "./engine";
export const sample: Archive = {
  "metadata.json": metadata,
  "profiles/electron-temperature.json": electron,
  "profiles/ion-temperature.json": ion,
  "profiles/electron-density.json": density
};
