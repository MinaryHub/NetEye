//! What happened when: traffic, state-changing commands and alerts over time, and the recent course
//! of process values.
//!
//! Everything else in the sensor is a running total. This module keeps the time axis for the
//! dashboard's charts within a fixed size: three resolutions of the same activity (10 s for 6 hours,
//! 1 min for 2 days, 1 h for 90 days). Packets only touch the bucket that is open now; it is added to
//! all three when time moves on. Buckets are kept by packet time, so an imported capture shows up at
//! the time it was recorded. A time without a bucket was not observed at all, which is not the same
//! as a quiet network: live capture opens buckets even when nothing arrives (`touch`).

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// (bucket width in ms, buckets kept), finest first. Every width divides the next one.
const TIERS: [(i64, usize); 3] = if cfg!(test) { [(10_000, 60), (60_000, 120), (3_600_000, 240)] }
                                 else { [(10_000, 2_160), (60_000, 2_880), (3_600_000, 2_160)] };
/// Column widths a chart may get, in seconds.
const STEPS: [i64; 15] = [10, 20, 30, 60, 120, 300, 600, 900, 1_800, 3_600, 7_200, 10_800, 21_600, 43_200, 86_400];
/// Observations further apart than this belong to different periods.
const PERIOD_GAP_MS: i64 = 3 * 3_600_000;
const MAX_PERIODS: usize = 12;
/// Latest time accepted, so arithmetic on damaged timestamps cannot overflow (year 5138).
const MAX_TIME: i64 = 100_000_000_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Activity {
    pub packets: u64,
    pub bytes: u64,
    /// Requests that change a device: writes, control, configuration, program and firmware.
    pub commands: u64,
    /// Detections per severity: critical, high, medium, low (every occurrence counts).
    pub alerts: [u64; 4],
}

impl Activity {
    fn add(&mut self, o: &Activity) {
        self.packets += o.packets;
        self.bytes += o.bytes;
        self.commands += o.commands;
        for (a, b) in self.alerts.iter_mut().zip(o.alerts) {
            *a += b;
        }
    }

    fn numbers(&self) -> [u64; 7] {
        let [critical, high, medium, low] = self.alerts;
        [self.packets, self.bytes, self.commands, critical, high, medium, low]
    }

    fn parse(data: &str) -> Option<Activity> {
        let [packets, bytes, commands, critical, high, medium, low] = serde_json::from_str::<[u64; 7]>(data).ok()?;
        Some(Activity { packets, bytes, commands, alerts: [critical, high, medium, low] })
    }
}

#[derive(Default)]
struct Tier {
    buckets: BTreeMap<i64, Activity>,
    /// Older buckets were dropped: times before the first one are unknown here.
    trimmed: bool,
    dirty: BTreeSet<i64>,
    /// Dropped buckets have to be deleted from the store.
    forget: bool,
}

impl Tier {
    fn covers(&self, from: i64) -> bool {
        !self.trimmed || self.buckets.first_key_value().is_some_and(|(first, _)| *first <= from)
    }

    fn trim(&mut self, limit: usize) {
        while self.buckets.len() > limit {
            if let Some((start, _)) = self.buckets.pop_first() {
                self.dirty.remove(&start);
            }
            (self.trimmed, self.forget) = (true, true);
        }
    }
}

/// Rows for the store: (width, start, data), and per width the start before which to delete.
#[derive(Default)]
pub struct HistoryChanges {
    pub rows: Vec<(i64, i64, String)>,
    pub floors: Vec<(i64, i64)>,
}

#[derive(Default)]
pub struct History {
    /// The bucket being filled: its start (once there is one), content, and its latest event.
    open: Option<i64>,
    current: Activity,
    pending: bool,
    last: i64,
    tiers: [Tier; 3],
}

fn align(time: i64, width: i64) -> i64 {
    time - time.rem_euclid(width)
}

impl History {
    #[inline]
    fn at(&mut self, now: i64) -> &mut Activity {
        let now = now.clamp(0, MAX_TIME);
        if !self.open.is_some_and(|start| (start..start + TIERS[0].0).contains(&now)) {
            self.close();
            (self.open, self.last) = (Some(align(now, TIERS[0].0)), now);
        }
        self.last = self.last.max(now);
        self.pending = true;
        &mut self.current
    }

    #[inline]
    pub fn frame(&mut self, now: i64, size: u32) {
        let a = self.at(now);
        a.packets += 1;
        a.bytes += size as u64;
    }

    pub fn command(&mut self, now: i64) {
        self.at(now).commands += 1;
    }

    pub fn alert(&mut self, now: i64, severity: &str) {
        let i = match severity { "critical" => 0, "high" => 1, "medium" => 2, _ => 3 };
        self.at(now).alerts[i] += 1;
    }

    /// The network is being watched right now, whether or not anything arrives.
    pub fn touch(&mut self, now: i64) {
        self.at(now);
    }

    /// Add the open bucket to every resolution. It may be filled further afterwards.
    fn close(&mut self) {
        let Some(open) = self.open.filter(|_| self.pending) else { return };
        for (tier, (width, limit)) in self.tiers.iter_mut().zip(TIERS) {
            let start = align(open, width);
            tier.buckets.entry(start).or_default().add(&self.current);
            tier.dirty.insert(start);
            tier.trim(limit);
        }
        self.current = Activity::default();
        self.pending = false;
    }

    /// Activity between two times in at most `columns` columns, and the periods with data.
    /// A row is `[start, packets, bytes, commands, critical, high, medium, low, observed ms]`.
    pub fn view(&mut self, from: i64, to: i64, columns: i64, now: i64) -> Value {
        self.close();
        let to = to.clamp(1, MAX_TIME);
        let from = from.clamp(0, to - 1);
        let tier = TIERS.iter().zip(&self.tiers).position(|(_, t)| t.covers(from)).unwrap_or(TIERS.len() - 1);
        let width = TIERS[tier].0;
        let step = STEPS.iter().map(|s| s * 1000)
            .find(|s| s % width == 0 && (to - from) / s <= columns.max(1))
            .unwrap_or(STEPS[STEPS.len() - 1] * 1000);
        let mut rows: Vec<(i64, Activity, i64)> = Vec::new();
        for (start, activity) in self.tiers[tier].buckets.range(align(from, step)..to) {
            let column = align(*start, step);
            if rows.last().is_none_or(|(at, ..)| *at != column) {
                rows.push((column, Activity::default(), 0));
            }
            let (_, total, observed) = rows.last_mut().unwrap();
            total.add(activity);
            // The bucket still being filled counts for the time it has lasted.
            let open = self.open.is_some_and(|open| align(open, width) == *start);
            *observed += if open { (self.last - start).clamp(1_000, width) } else { width };
        }
        let rows: Vec<Value> = rows.into_iter().map(|(start, a, observed)| {
            let mut row = vec![json!(start)];
            row.extend(a.numbers().map(Value::from));
            row.push(json!(observed));
            Value::Array(row)
        }).collect();
        json!({"now": now, "from": from, "to": to, "step": step, "rows": rows, "periods": self.periods()})
    }

    /// Stretches of time with observations, latest first: `[from, to]`.
    fn periods(&self) -> Vec<[i64; 2]> {
        let hour = TIERS[2].0;
        let mut found: Vec<[i64; 2]> = Vec::new();
        for start in self.tiers[2].buckets.keys() {
            match found.last_mut() {
                Some(period) if start - period[1] < PERIOD_GAP_MS => period[1] = start + hour,
                _ => found.push([*start, start + hour]),
            }
        }
        let mut found: Vec<[i64; 2]> = found.into_iter().rev().take(MAX_PERIODS).collect();
        for period in &mut found {
            // The hours give the outline; a finer resolution, where it is still kept, the exact ends.
            for (tier, (width, _)) in self.tiers.iter().zip(TIERS) {
                let mut inside = tier.buckets.range(period[0]..period[1]);
                if tier.covers(period[0]) && let Some((first, _)) = inside.next() {
                    let last = inside.next_back().map_or(*first, |(start, _)| *start);
                    *period = [*first, last + width];
                    break;
                }
            }
        }
        found
    }

    pub fn take_changes(&mut self) -> HistoryChanges {
        self.close();
        let mut changes = HistoryChanges::default();
        for (tier, (width, _)) in self.tiers.iter_mut().zip(TIERS) {
            for start in std::mem::take(&mut tier.dirty) {
                if let Some(activity) = tier.buckets.get(&start) {
                    changes.rows.push((width, start, json!(activity.numbers()).to_string()));
                }
            }
            if std::mem::take(&mut tier.forget) && let Some((first, _)) = tier.buckets.first_key_value() {
                changes.floors.push((width, *first));
            }
        }
        changes
    }

    /// The store lost everything handed to it before: hand it over again.
    pub fn requeue(&mut self) {
        for tier in &mut self.tiers {
            tier.dirty = tier.buckets.keys().copied().collect();
            tier.forget = tier.trimmed;
        }
    }

    pub fn restore(&mut self, rows: impl IntoIterator<Item = (i64, i64, String)>) {
        for (width, start, data) in rows {
            let Some(i) = TIERS.iter().position(|(w, _)| *w == width) else { continue };
            if (0..=MAX_TIME).contains(&start) && let Some(activity) = Activity::parse(&data) {
                self.tiers[i].buckets.insert(align(start, width), activity);
            }
        }
        for (tier, (_, limit)) in self.tiers.iter_mut().zip(TIERS) {
            tier.trim(limit);
            // Whether a full table has lost older buckets is not stored: assume it has.
            tier.trimmed |= tier.buckets.len() >= limit;
        }
    }

    #[cfg(test)]
    pub fn sizes(&self) -> [usize; 3] {
        [0, 1, 2].map(|i| self.tiers[i].buckets.len())
    }
}

/// Bin widths of a value's course: it starts with every second and gets coarser as it gets longer, in
/// small steps so that enough bins remain.
const TREND_WIDTHS: [i64; 9] = [1_000, 2_000, 5_000, 10_000, 20_000, 30_000, 60_000, 120_000, 300_000];
const TREND_BINS: usize = 120;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Bin {
    pub start: i64,
    pub min: f64,
    pub max: f64,
    pub last: f64,
}

/// The recent course of one process value (up to 10 hours), in at most `TREND_BINS` bins that keep
/// the extremes, so a short excursion stays visible. In memory only.
#[derive(Clone, Debug, Default)]
pub struct Trend {
    /// Index in `TREND_WIDTHS`.
    width: usize,
    /// The bin being filled and its end, apart from the finished ones: this runs for every value of
    /// every packet, so a value in the same bin costs neither a division nor a look at the queue.
    open: Bin,
    end: i64,
    bins: VecDeque<Bin>,
}

impl Trend {
    #[inline]
    pub fn add(&mut self, now: i64, value: f64) {
        if !value.is_finite() {
            return;
        }
        if now >= self.open.start && now < self.end {
            let bin = &mut self.open;
            (bin.min, bin.max, bin.last) = (bin.min.min(value), bin.max.max(value), value);
        } else {
            self.begin(now.clamp(0, MAX_TIME), value);
        }
    }

    /// Start the next bin, and make all of them wider once there are too many.
    #[cold]
    fn begin(&mut self, now: i64, value: f64) {
        if self.end > 0 {
            if now < self.open.start {
                return; // an older capture analysed later
            }
            self.bins.push_back(self.open);
        }
        let mut width = TREND_WIDTHS[self.width];
        while self.bins.len() >= TREND_BINS {
            if self.width + 1 < TREND_WIDTHS.len() {
                self.width += 1;
                width = TREND_WIDTHS[self.width];
                self.widen(width);
            } else {
                self.bins.pop_front();
            }
        }
        let start = align(now, width);
        self.open = Bin { start, min: value, max: value, last: value };
        self.end = start + width;
        // After widening, the last finished bin can cover the same time as the new one.
        if let Some(bin) = self.bins.pop_back_if(|bin| bin.start == start) {
            (self.open.min, self.open.max) = (bin.min.min(value), bin.max.max(value));
        }
    }

    fn widen(&mut self, width: i64) {
        for bin in std::mem::take(&mut self.bins) {
            let start = align(bin.start, width);
            match self.bins.back_mut() {
                Some(b) if b.start == start => (b.min, b.max, b.last) = (b.min.min(bin.min), b.max.max(bin.max), bin.last),
                _ => self.bins.push_back(Bin { start, ..bin }),
            }
        }
    }

    fn all(&self) -> impl Iterator<Item = &Bin> {
        self.bins.iter().chain((self.end > 0).then_some(&self.open))
    }

    pub fn view(&self) -> Value {
        json!({"width": TREND_WIDTHS[self.width],
               "bins": self.all().map(|b| json!([b.start, b.min, b.max, b.last])).collect::<Vec<_>>()})
    }

    #[cfg(test)]
    pub fn bins(&self) -> Vec<Bin> {
        self.all().copied().collect()
    }
}
