//! Synthetic desktop exercise shared by the two loopback commands.
use crate::Result;

pub const QUESTION: &[u8] = b"What is 6 x 7?";

#[derive(Default)]
pub struct Exercise {
    saved: Option<(String, String)>,
    pub grades: u32,
}
impl Exercise {
    pub fn submit(&mut self, message: &[u8]) -> Result<String> {
        let answer = std::str::from_utf8(message)?
            .strip_prefix("attempt-1:")
            .ok_or("Unknown operation")?;
        if !(1..=3).contains(&answer.len()) || !answer.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid answer".into());
        }
        if let Some((previous, receipt)) = &self.saved {
            if previous != answer {
                return Err("Attempt already used".into());
            }
            return Ok(receipt.clone());
        }
        self.grades += 1;
        let grade = if answer == "42" {
            "Correct"
        } else {
            "Try again"
        };
        let receipt = format!("attempt-1: {grade}");
        self.saved = Some((answer.into(), receipt.clone()));
        Ok(receipt)
    }
}
#[test]
fn retries_are_bound_to_the_answer() -> Result<()> {
    let mut e = Exercise::default();
    assert_eq!(e.submit(b"attempt-1:42")?, e.submit(b"attempt-1:42")?);
    assert!(e.submit(b"attempt-1:41").is_err());
    assert_eq!(e.grades, 1);
    Ok(())
}

#[test]
fn invalid_submissions_do_not_consume_the_attempt() -> Result<()> {
    let mut e = Exercise::default();
    for bad in [
        "attempt-2:42",
        "attempt-1:",
        "attempt-1:1234",
        "attempt-1:abc",
    ] {
        assert!(e.submit(bad.as_bytes()).is_err());
    }
    assert_eq!(e.grades, 0);
    let original = e.submit(b"attempt-1:40")?;
    assert!(e.submit(b"attempt-1:42").is_err());
    assert_eq!(e.submit(b"attempt-1:40")?, original);
    assert_eq!(e.grades, 1);
    Ok(())
}
