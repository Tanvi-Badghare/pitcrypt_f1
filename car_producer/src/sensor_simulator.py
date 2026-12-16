import os
import json
import random
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional

try:
    from .corner_lookup import CornerLookup
except ImportError:
    from corner_lookup import CornerLookup

import numpy as np
import pandas as pd

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s — %(levelname)s — %(message)s",
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROCESSED_DIR = os.path.join(ROOT, "data", "processed")
THRESHOLDS_PATH = os.path.join(PROCESSED_DIR, "thresholds.json")

CHANNELS = [
    "Speed", "RPM", "Throttle", "Brake", "nGear", "DRS",
    "X", "Y", "Distance",
]
VALID_TEAMS = ["mercedes", "redbull", "ferrari", "mclaren", "williams"]
VALID_SESSIONS = ["R", "Q", "S"]
AVAILABLE_RACES = [
    "Australia", "Japan", "Bahrain", "Saudi Arabia", "Monaco",
    "Silverstone", "Netherlands", "Monza", "Baku", "Singapore",
    "São Paulo", "Qatar", "Abu Dhabi",
]
SPRINT_RACES = ["São Paulo", "Qatar"]
NOISE_CONFIG = {
    "Speed": 0.05, "RPM": 10.0, "Throttle": 0.1,
    "Brake": 0.0, "nGear": 0.0, "DRS": 0.0,
}
ABSOLUTE_TIME_COLUMNS = ("Date", "Timestamp", "timestamp", "datetime")
RELATIVE_TIME_COLUMNS = ("SessionTime", "Time", "session_time")


class SensorSimulator:
    """Streams telemetry. `timestamp` is emission time; source timing is
    preserved separately in `source_timestamp` and `source_time_s`.
    """

    def __init__(
        self,
        team: str = "mercedes",
        race: Optional[str] = None,
        session: str = "R",
        driver: Optional[str] = None,
        lap: Optional[int] = None,
        add_noise: bool = True,
        inject_anomalies: bool = False,
        anomaly_rate: float = 0.001,
    ):
        self.team = self._validate_team(team)
        self.session = self._validate_session(session)
        self.driver = driver.strip().upper() if driver else None
        self.lap = int(lap) if lap is not None else None
        if self.lap is not None and self.lap < 1:
            raise ValueError("lap must be a positive integer.")
        if not 0 <= float(anomaly_rate) <= 1:
            raise ValueError("anomaly_rate must be between 0 and 1.")

        self.race = self._select_race(race)
        self.corner_lookup = CornerLookup(self.race)
        self.add_noise = bool(add_noise)
        self.inject_anomalies = bool(inject_anomalies)
        self.anomaly_rate = float(anomaly_rate)
        self.thresholds = self._load_thresholds()
        self.data = self._load_data()
        self._idx = 0
        self._total = len(self.data)

        logging.info(
            "Simulator ready — %s | %s | %s (%s frames)",
            self.team, self.race, self.session, self._total,
        )

    @staticmethod
    def _validate_team(team: str) -> str:
        if not isinstance(team, str) or team.strip().lower() not in VALID_TEAMS:
            raise ValueError(f"Invalid team {team!r}; choose from {VALID_TEAMS}.")
        return team.strip().lower()

    @staticmethod
    def _validate_session(session: str) -> str:
        if not isinstance(session, str) or session.strip().upper() not in VALID_SESSIONS:
            raise ValueError(f"Invalid session {session!r}; choose from {VALID_SESSIONS}.")
        return session.strip().upper()

    def _select_race(self, race: Optional[str]) -> str:
        if race is None:
            choices = SPRINT_RACES if self.session == "S" else AVAILABLE_RACES
            selected = random.choice(choices)
            logging.info("Random race selected: %s", selected)
            return selected
        race = race.strip() if isinstance(race, str) else race
        if race not in AVAILABLE_RACES:
            raise ValueError(f"Invalid race {race!r}; available: {AVAILABLE_RACES}")
        if self.session == "S" and race not in SPRINT_RACES:
            raise ValueError(f"{race!r} has no sprint session; choose {SPRINT_RACES}.")
        return race

    def _load_thresholds(self) -> Dict[str, Any]:
        if not os.path.isfile(THRESHOLDS_PATH):
            logging.warning("thresholds.json not found: %s", THRESHOLDS_PATH)
            return {}
        try:
            with open(THRESHOLDS_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("thresholds.json root must be an object")
            return data
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            logging.error("Could not load thresholds: %s", exc)
            return {}

    @staticmethod
    def _normalise_name(value: str) -> str:
        return " ".join(str(value).replace("_", " ").replace("-", " ").split()).casefold()

    def _metadata_from_filename(self, filename: str) -> Dict[str, str]:
        """Recognises team_<race_words>_<R|Q|S>.csv."""
        stem = os.path.splitext(os.path.basename(filename))[0]
        prefix = self.team + "_"
        if not stem.casefold().startswith(prefix.casefold()):
            return {}
        parts = stem[len(prefix):].split("_")
        if len(parts) < 2 or parts[-1].upper() not in VALID_SESSIONS:
            return {}
        session = parts[-1].upper()
        race_text = " ".join(parts[:-1])
        lookup = {self._normalise_name(r): r for r in AVAILABLE_RACES}
        race = lookup.get(self._normalise_name(race_text))
        return {"Race": race, "Session": session} if race else {}

    def _load_data(self) -> pd.DataFrame:
        if not os.path.isdir(PROCESSED_DIR):
            raise FileNotFoundError(
                f"Processed data directory not found: {PROCESSED_DIR}. "
                "Run forensic_analysis.py first."
            )

        baseline = os.path.join(PROCESSED_DIR, f"{self.team}_baseline.csv")
        if os.path.isfile(baseline):
            logging.info("Loading baseline: %s", baseline)
            df = pd.read_csv(baseline)
            print(f"Found baseline CSV: {baseline} ({len(df):,} rows)")
        else:
            raw_dir = os.path.join(ROOT, "data", "raw")
            if not os.path.isdir(raw_dir):
                raise FileNotFoundError(
                    "No baseline or raw data directory. Fetch and preprocess telemetry first."
                )
            files = sorted(
                f for f in os.listdir(raw_dir)
                if f.lower().startswith(self.team) and f.lower().endswith(".csv")
            )
            if not files:
                raise FileNotFoundError(f"No CSV files for {self.team!r} in {raw_dir}")
            chunks = []
            for filename in files:
                path = os.path.join(raw_dir, filename)
                try:
                    chunk = pd.read_csv(path)
                    for key, value in self._metadata_from_filename(filename).items():
                        if key not in chunk.columns:
                            chunk[key] = value
                    chunks.append(chunk)
                    print(f"Loaded {filename}: {len(chunk):,} rows")
                except Exception as exc:
                    logging.warning("Skipped %s: %s", filename, exc)
            if not chunks:
                raise ValueError("No valid raw CSV files could be loaded.")
            df = pd.concat(chunks, ignore_index=True, sort=False)

        missing = [c for c in CHANNELS if c not in df.columns]
        if missing:
            raise ValueError(
                f"Missing telemetry columns: {missing}. Available: {list(df.columns)}"
            )

        before = len(df)
        for column in CHANNELS:
            df[column] = pd.to_numeric(df[column], errors="coerce")
        df = df.dropna(subset=CHANNELS).copy()
        df = df[(df["X"] != 0) & (df["Y"] != 0)].copy()
        after_cleaning = len(df)

        if "Race" in df.columns:
            df = df[df["Race"].astype(str).str.casefold() == self.race.casefold()]
        if "Session" in df.columns:
            df = df[df["Session"].astype(str).str.upper() == self.session]
        if self.driver and "Driver" in df.columns:
            df = df[df["Driver"].astype(str).str.upper() == self.driver]
        if self.lap is not None and "LapNumber" in df.columns:
            lap_values = pd.to_numeric(df["LapNumber"], errors="coerce")
            df = df[lap_values == self.lap]

        df = df.reset_index(drop=True)
        if df.empty:
            raise ValueError(
                "No rows remain after cleaning/filtering for "
                f"{self.team} | {self.race} | {self.session} | "
                f"driver={self.driver or 'ALL'} | lap={self.lap or 'ALL'}. "
                "Check CSV metadata and selected filters."
            )

        print(f"Rows: {before:,} loaded; {after_cleaning:,} after cleaning; {len(df):,} after filters.")
        if "Driver" in df.columns:
            print("Throttle diagnostic by driver:")
            print(df.groupby("Driver")["Throttle"].agg(["count", "min", "max", "mean"]).to_string())
        return df

    @staticmethod
    def _absolute_timestamp(value: Any) -> Optional[str]:
        if value is None:
            return None
        try:
            if pd.isna(value):
                return None
            stamp = pd.Timestamp(value)
            if stamp.tzinfo is None:
                stamp = stamp.tz_localize("UTC")
            else:
                stamp = stamp.tz_convert("UTC")
            return stamp.isoformat()
        except (TypeError, ValueError, OverflowError):
            return None

    @staticmethod
    def _seconds(value: Any) -> Optional[float]:
        if value is None:
            return None
        try:
            if pd.isna(value):
                return None
            if isinstance(value, (pd.Timedelta, np.timedelta64)):
                return float(pd.Timedelta(value).total_seconds())
            if hasattr(value, "total_seconds"):
                return float(value.total_seconds())
            return float(value)
        except (TypeError, ValueError, OverflowError):
            return None

    def _source_timing(self, row: pd.Series) -> Dict[str, Any]:
        timing = {"source_timestamp": None, "source_time_s": None}
        for col in ABSOLUTE_TIME_COLUMNS:
            if col in row.index:
                timing["source_timestamp"] = self._absolute_timestamp(row[col])
                if timing["source_timestamp"] is not None:
                    break
        for col in RELATIVE_TIME_COLUMNS:
            if col in row.index:
                timing["source_time_s"] = self._seconds(row[col])
                if timing["source_time_s"] is not None:
                    break
        return timing

    def _add_noise(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        for channel, std in NOISE_CONFIG.items():
            if std > 0 and channel in frame:
                frame[channel] = float(frame[channel]) + float(np.random.normal(0, std))
        for channel in ("Throttle", "Brake"):
            if channel in frame:
                frame[channel] = round(min(100.0, max(0.0, float(frame[channel]))), 4)
        for channel in ("Speed", "RPM"):
            if channel in frame:
                frame[channel] = round(max(0.0, float(frame[channel])), 4)
        return frame

    def _inject_anomaly(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        candidates = [c for c in CHANNELS if c not in {
            "Brake", "DRS", "nGear", "X", "Y", "Distance"
        }]
        channel = random.choice(candidates)
        thresholds = self.thresholds.get(self.team) or self.thresholds.get("combined", {})
        bounds = thresholds.get(channel, {}) if isinstance(thresholds, dict) else {}
        upper = bounds.get("upper") if isinstance(bounds, dict) else None
        if upper is None:
            logging.warning("No upper threshold available for %s anomaly.", channel)
            return frame
        frame[channel] = round(float(upper) * 1.5, 4)
        frame["_anomaly_injected"] = True
        frame["_anomaly_channel"] = channel
        return frame

    def get_next_frame(self) -> Dict[str, Any]:
        """Return the next frame; loop to the beginning when exhausted."""
        if self._total == 0:
            raise RuntimeError("No telemetry data loaded.")
        if self._idx >= self._total:
            self._idx = 0
            logging.info("Data exhausted — looping to start.")

        row = self.data.iloc[self._idx]
        self._idx += 1
        frame: Dict[str, Any] = {
            "team": self.team,
            "race": str(row.get("Race", self.race)),
            "session": str(row.get("Session", self.session)),
            "lap": int(row.get("LapNumber", 0)),
            "driver": str(row.get("Driver", "UNK")),
            # Emission timestamp for measuring pipeline latency.
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "frame_index": self._idx,
        }
        frame.update(self._source_timing(row))

        for channel in CHANNELS:
            value = row.get(channel, 0)
            if channel in ("Brake", "nGear", "DRS"):
                frame[channel] = int(value)
            elif channel in ("X", "Y", "Distance"):
                frame[channel] = round(float(value), 2)
            else:
                frame[channel] = round(float(value), 4)

        frame["track_position"] = self.corner_lookup.label(
            float(row.get("X", 0)), float(row.get("Y", 0))
        )
        if self.add_noise:
            frame = self._add_noise(frame)
        if self.inject_anomalies and random.random() < self.anomaly_rate:
            frame = self._inject_anomaly(frame)
        return frame

    def stream(self, n_frames: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        """Yield n_frames frames, or continue indefinitely when n_frames=None."""
        if n_frames is not None and n_frames < 0:
            raise ValueError("n_frames must be non-negative or None.")
        count = 0
        while n_frames is None or count < n_frames:
            yield self.get_next_frame()
            count += 1

    def reset(self) -> None:
        self._idx = 0
        logging.info("Stream reset to frame 0.")

    @property
    def available_drivers(self) -> list:
        if self.data is not None and "Driver" in self.data.columns:
            return sorted(self.data["Driver"].dropna().astype(str).unique().tolist())
        return []

    @property
    def available_laps(self) -> list:
        if self.data is not None and "LapNumber" in self.data.columns:
            values = pd.to_numeric(self.data["LapNumber"], errors="coerce").dropna()
            return sorted(values.astype(int).unique().tolist())
        return []

    @property
    def total_frames(self) -> int:
        return self._total

    @property
    def current_index(self) -> int:
        return self._idx

    @property
    def progress(self) -> float:
        return round((self._idx / self._total) * 100, 2) if self._total else 0.0


if __name__ == "__main__":
    print("\n" + "=" * 50)
    print("  SensorSimulator — Self Test")
    print("=" * 50)

    print("\n[Test 1] Mercedes — Bahrain Race")
    sim = SensorSimulator(
        team="mercedes", race="Bahrain", session="R",
        add_noise=True, inject_anomalies=False,
    )
    for i, frame in enumerate(sim.stream(n_frames=5), start=1):
        print(
            f"Frame {i}: Speed={frame['Speed']} | RPM={frame['RPM']} | "
            f"Throttle={frame['Throttle']}% | Gear={frame['nGear']} | "
            f"DRS={frame['DRS']} | Position={frame['track_position']} | "
            f"Source time={frame.get('source_time_s')}"
        )

    print("\n[Test 2] Red Bull — Random Race")
    sim2 = SensorSimulator(
        team="redbull", session="R", add_noise=True,
        inject_anomalies=True, anomaly_rate=0.5,
    )
    for i, frame in enumerate(sim2.stream(n_frames=5), start=1):
        print(
            f"Frame {i}: Speed={frame['Speed']} | "
            f"Anomaly={frame.get('_anomaly_injected', False)} | "
            f"Channel={frame.get('_anomaly_channel', '-')}"
        )

    print("\n[Test 3] Mercedes — São Paulo Sprint")
    sim3 = SensorSimulator(
        team="mercedes", race="São Paulo", session="S", add_noise=True,
    )
    print(sim3.get_next_frame())

    print("\n[Test 4] Progress")
    print(f"Total frames: {sim.total_frames:,}")
    print(f"Current index: {sim.current_index}")
    print(f"Progress: {sim.progress}%")
    print("\nSensorSimulator self-test complete.")
