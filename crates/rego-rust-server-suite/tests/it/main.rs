//! Tests of the suite itself, without OPA. A small server plays back the
//! recorded answers. In strict mode, every case must pass with them, and must
//! fail if any one answer has a fault.

mod faults;
mod files;
mod judgement;
mod replay;
