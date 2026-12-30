//! Local measurements only. The receiving endpoint controls progress with cumulative ACKs.
use super::{Socket, returning::Link};
use menterelay_lab::{Result, exercise::Exercise};
use std::time::Instant;
use tungstenite::Message;

const CHUNK: usize = 16384 - 17 - 16;

fn send(socket: &mut Socket, op: u8, id: &[u8; 16], body: &[u8]) -> Result<()> {
    socket.send(Message::Binary([&[op][..], id, body].concat().into()))?;
    Ok(())
}
fn receive(socket: &mut Socket, op: u8, id: &[u8; 16]) -> Result<Vec<u8>> {
    let Message::Binary(data) = socket.read()? else {
        return Err("Missing packet".into());
    };
    if data.len() < 17 || data[0] != op || data[1..17] != *id {
        return Err("Unexpected packet".into());
    }
    Ok(data[17..].to_vec())
}

pub fn measure(link: &mut Link, desktop: &mut Socket, phone: &mut Socket) -> Result<()> {
    let mut svg =
        String::from("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 128 128\">");
    for i in 0..12000 {
        svg.push_str(&format!(
            "<circle cx=\"{}\" cy=\"{}\" r=\"0.4\"/>",
            i % 128,
            i / 128
        ));
    }
    svg.push_str(&" ".repeat(512 * 1024 - svg.len() - 6));
    svg.push_str("</svg>");
    let mut received = Vec::new();
    let mut sent = 0u32;
    let mut answer_us = 0;
    let started = Instant::now();
    let mut exercise = Exercise::default();
    for (index, window) in svg.as_bytes().chunks(4 * CHUNK).enumerate() {
        let pieces = window.chunks(CHUNK);
        for chunk in pieces.clone() {
            send(desktop, 17, &link.id, &link.computer.seal(chunk)?)?;
            sent += 1;
        }
        // Leave the download unconsumed while the phone answers in the opposite direction.
        if index == 0 {
            let answer = Instant::now();
            send(phone, 16, &link.id, &link.handset.seal(b"attempt-1:42")?)?;
            let plain = link.computer.open(&receive(desktop, 16, &link.id)?)?;
            let receipt = exercise.submit(&plain)?;
            answer_us = answer.elapsed().as_micros();
            send(
                desktop,
                16,
                &link.id,
                &link.computer.seal(receipt.as_bytes())?,
            )?;
            sent += 1;
        }
        for _ in pieces {
            received.extend(link.handset.open(&receive(phone, 17, &link.id)?)?);
        }
        if index == 0 && link.handset.open(&receive(phone, 16, &link.id)?)? != b"attempt-1: Correct"
        {
            return Err("Foreground receipt mismatch".into());
        }
        send(phone, 18, &link.id, &sent.to_be_bytes())?;
        if receive(desktop, 18, &link.id)? != sent.to_be_bytes() {
            return Err("Unexpected credit".into());
        }
    }
    if received != svg.as_bytes() || exercise.grades != 1 {
        return Err("Transfer failed".into());
    }
    let total_us = started.elapsed().as_micros();
    // Deliberately overrun a stalled receiver. No fifth packet may reach it.
    for _ in 0..5 {
        send(
            desktop,
            17,
            &link.id,
            &link.computer.seal(&svg.as_bytes()[..CHUNK])?,
        )?;
    }
    for _ in 0..4 {
        link.handset.open(&receive(phone, 17, &link.id)?)?;
    }
    match phone.read()? {
        Message::Close(Some(close)) if u16::from(close.code) == 4009 => (),
        _ => return Err("Slow receiver was not bounded".into()),
    }
    println!("traffic {answer_us} {total_us}");
    Ok(())
}
