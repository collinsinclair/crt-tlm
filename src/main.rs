use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

// Protocol constants from ICD
const START_MARKER: u32 = 1234567890;
const END_MARKER: i32 = -1234567890;
const TM_REQUEST_SIZE: u32 = 64;

// Telemetry channels (from ICD Table 58)
const TM_CHANNEL_A: u32 = 0;
const TM_CHANNEL_B: u32 = 1;
const TM_CHANNEL_C: u32 = 2;
const TM_CHANNEL_D: u32 = 3;
const TM_CHANNEL_E: u32 = 4;
const TM_CHANNEL_F: u32 = 5;
const TM_CHANNEL_G: u32 = 6;
const TM_CHANNEL_H: u32 = 7;

// Data flow types
const PERMANENT_FLOW: u32 = 0;
const SINGLE_FRAME: u32 = 1;
const PERMANENT_FLOW_DUMMY: u32 = 2;
const STOP_TM: u32 = 0x80;

#[derive(Debug)]
struct TelemetryMessage {
    time_tag_1: u32,
    time_tag_2: u32,
    sequence_counter: u32,
    frame_check_result: u32,
    frame_sync_status: u32,
    bit_slip_status: u32,
    tm_delay: u32,
    frame_length: u32,
    sync_word_length: u32,
    frame_check_decoder: u32,
    transmitted_data_info: u32,
    payload: Vec<u8>,
}

fn main() {
    let args: Vec<String> = env::args().collect();

    // Check for --binary flag
    let binary_mode = args.contains(&"--binary".to_string());
    // let mut arg_offset = 0;

    // Filter out --binary flag to get actual args
    let filtered_args: Vec<String> = args
        .iter()
        .filter(|&arg| arg != "--binary")
        .cloned()
        .collect();

    if filtered_args.len() != 4 {
        println!(
            "Usage: {} [--binary] <ip_address> <tm_channel> <flow_type>",
            args[0]
        );
        println!("  --binary: Output raw payload data to stdout (for piping)");
        println!("  ip_address: CORTEX CRT IP address");
        println!("  tm_channel: A, B, C, D, E, F, G, or H");
        println!("  flow_type: permanent, single, permanent_dummy, or stop");
        println!();
        println!("Examples:");
        println!("  {} 192.168.1.100 C permanent", args[0]);
        println!(
            "  {} --binary 192.168.1.100 C permanent | ber_analyzer",
            args[0]
        );
        return;
    }

    let ip = &filtered_args[1];
    let channel = &filtered_args[2];
    let flow_type = &filtered_args[3];

    let tm_channel = match channel.to_uppercase().as_str() {
        "A" => TM_CHANNEL_A,
        "B" => TM_CHANNEL_B,
        "C" => TM_CHANNEL_C,
        "D" => TM_CHANNEL_D,
        "E" => TM_CHANNEL_E,
        "F" => TM_CHANNEL_F,
        "G" => TM_CHANNEL_G,
        "H" => TM_CHANNEL_H,
        _ => {
            eprintln!("Invalid channel: {}. Use A-H", channel);
            return;
        }
    };

    let data_flow = match flow_type.to_lowercase().as_str() {
        "permanent" => PERMANENT_FLOW,
        "single" => SINGLE_FRAME,
        "permanent_dummy" => PERMANENT_FLOW_DUMMY,
        "stop" => STOP_TM,
        _ => {
            eprintln!(
                "Invalid flow type: {}. Use permanent, single, permanent_dummy, or stop",
                flow_type
            );
            return;
        }
    };

    if !binary_mode {
        println!("Connecting to CORTEX CRT at {}:3070", ip);
        println!("Channel: {}, Flow Type: {}", channel, flow_type);
    } else {
        eprintln!("Connecting to CORTEX CRT at {}:3070", ip);
        eprintln!(
            "Channel: {}, Flow Type: {} (binary mode)",
            channel, flow_type
        );
    }

    if let Err(e) = run_client(ip, tm_channel, data_flow, binary_mode) {
        eprintln!("Error: {}", e);
    }
}

fn run_client(
    ip: &str,
    tm_channel: u32,
    data_flow: u32,
    binary_mode: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Connect to telemetry port (3070)
    let address = format!("{}:3070", ip);
    let mut stream = TcpStream::connect(&address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    if binary_mode {
        eprintln!("Connected to {}", address);
    } else {
        println!("Connected to {}", address);
    }

    // Send telemetry request
    let request = build_telemetry_request(tm_channel, data_flow);
    stream.write_all(&request)?;

    if binary_mode {
        eprintln!("Sent telemetry request");
    } else {
        println!("Sent telemetry request");
    }

    if data_flow == STOP_TM {
        // Handle stop acknowledgement
        let ack = read_stop_acknowledgement(&mut stream)?;
        if binary_mode {
            eprintln!("Stop TM acknowledged: {}", ack);
        } else {
            println!("Stop TM acknowledged: {}", ack);
        }
        return Ok(());
    }

    // Read telemetry messages
    let start_time = Instant::now();
    let mut message_count = 0;
    let mut total_bytes = 0;
    let mut last_stats_time = start_time;

    loop {
        match read_telemetry_message(&mut stream) {
            Ok(msg) => {
                message_count += 1;
                total_bytes += msg.payload.len() + 44; // 44 = header overhead

                if binary_mode {
                    // Output raw payload to stdout for piping
                    std::io::stdout().write_all(&msg.payload)?;
                    std::io::stdout().flush()?;
                } else {
                    // Normal mode - print message info
                    if message_count <= 5 {
                        println!(
                            "Message {}: seq={}, sync_status={}, frame_len={}, payload_len={}",
                            message_count,
                            msg.sequence_counter,
                            msg.frame_sync_status,
                            msg.frame_length,
                            msg.payload.len()
                        );
                    }
                }

                // Print throughput stats every 5 seconds (to stderr in binary mode)
                if last_stats_time.elapsed() >= Duration::from_secs(5) {
                    let elapsed = start_time.elapsed().as_secs_f64();
                    let mbps = (total_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
                    let stats_msg = format!(
                        "Stats: {} messages, {:.2} Mbps, {:.0} msg/sec",
                        message_count,
                        mbps,
                        message_count as f64 / elapsed
                    );

                    if binary_mode {
                        eprintln!("{}", stats_msg);
                    } else {
                        println!("{}", stats_msg);
                    }
                    last_stats_time = Instant::now();
                }

                // For BER testing - you can access msg.payload here
                // Example: analyze_payload_for_ber(&msg.payload);
            }
            Err(e) => {
                eprintln!("Error reading message: {}", e);
                break;
            }
        }
    }

    Ok(())
}

fn build_telemetry_request(tm_channel: u32, data_flow: u32) -> Vec<u8> {
    let mut request = Vec::with_capacity(64);

    // Standard TCP-IP Header (12 bytes)
    request.extend(&START_MARKER.to_be_bytes()); // Start marker
    request.extend(&TM_REQUEST_SIZE.to_be_bytes()); // Message size
    request.extend(&0u32.to_be_bytes()); // Flow ID (0 for TM requests)

    // Telemetry request payload (52 bytes)
    request.extend(&tm_channel.to_be_bytes()); // TM channel
    request.extend(&0u32.to_be_bytes()); // Buffered frames (0 = real-time)
    request.extend(&data_flow.to_be_bytes()); // Data flow type
    request.extend(&0u32.to_be_bytes()); // Filtering param 1
    request.extend(&0u32.to_be_bytes()); // Filtering param 2
    request.extend(&0u32.to_be_bytes()); // Filtering param 3
    request.extend(&0u32.to_be_bytes()); // Filtering param 4
    request.extend(&0u32.to_be_bytes()); // First time tag field
    request.extend(&0u32.to_be_bytes()); // Second time tag field
    request.extend(&0u32.to_be_bytes()); // Last time tag field 1
    request.extend(&0u32.to_be_bytes()); // Last time tag field 2
    request.extend(&0u32.to_be_bytes()); // File parameters

    // Postamble (4 bytes)
    request.extend(&END_MARKER.to_be_bytes());

    assert_eq!(request.len(), 64);
    request
}

fn read_u32_be(stream: &mut TcpStream) -> Result<u32, std::io::Error> {
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

fn read_i32_be(stream: &mut TcpStream) -> Result<i32, std::io::Error> {
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf)?;
    Ok(i32::from_be_bytes(buf))
}

fn read_stop_acknowledgement(stream: &mut TcpStream) -> Result<String, Box<dyn std::error::Error>> {
    // Read header
    let start = read_u32_be(stream)?;
    // let size = read_u32_be(stream)?;
    // let flow_id = read_u32_be(stream)?;

    if start != START_MARKER {
        return Err("Invalid start marker in stop ack".into());
    }

    // Read response code
    let code = read_u32_be(stream)?;

    // Read postamble
    let end = read_i32_be(stream)?;
    if end != END_MARKER {
        return Err("Invalid end marker in stop ack".into());
    }

    let result = match code {
        0 => "OK".to_string(),
        1 => "Invalid syntax".to_string(),
        2 => "TM chain not mounted".to_string(),
        3 => "No matching OTT Data".to_string(),
        _ => format!("Unknown code: {}", code),
    };

    Ok(result)
}

fn read_telemetry_message(
    stream: &mut TcpStream,
) -> Result<TelemetryMessage, Box<dyn std::error::Error>> {
    // Read standard TCP-IP header
    let start = read_u32_be(stream)?;
    let total_size = read_u32_be(stream)?;
    // let flow_id = read_u32_be(stream)?;

    if start != START_MARKER {
        return Err(format!(
            "Invalid start marker: {} (expected {})",
            start, START_MARKER
        )
        .into());
    }

    // Calculate payload size (total - header - postamble)
    let payload_size = total_size as usize - 12 - 4;

    // Read telemetry message fields (40 bytes of metadata)
    let time_tag_1 = read_u32_be(stream)?;
    let time_tag_2 = read_u32_be(stream)?;
    let sequence_counter = read_u32_be(stream)?;
    let frame_check_result = read_u32_be(stream)?;
    let frame_sync_status = read_u32_be(stream)?;
    let bit_slip_status = read_u32_be(stream)?;
    let tm_delay = read_u32_be(stream)?;
    let frame_length = read_u32_be(stream)?;
    let sync_word_length = read_u32_be(stream)?;
    let frame_check_decoder = read_u32_be(stream)?;
    let transmitted_data_info = read_u32_be(stream)?;

    // Skip unused bytes (8 bytes)
    let mut unused = [0u8; 8];
    stream.read_exact(&mut unused)?;

    // Read raw telemetry payload
    let frame_payload_size = payload_size - 48; // 40 bytes metadata + 8 unused
    let mut payload = vec![0u8; frame_payload_size];
    stream.read_exact(&mut payload)?;

    // Read postamble
    let end = read_i32_be(stream)?;
    if end != END_MARKER {
        return Err(format!("Invalid end marker: {} (expected {})", end, END_MARKER).into());
    }

    Ok(TelemetryMessage {
        time_tag_1,
        time_tag_2,
        sequence_counter,
        frame_check_result,
        frame_sync_status,
        bit_slip_status,
        tm_delay,
        frame_length,
        sync_word_length,
        frame_check_decoder,
        transmitted_data_info,
        payload,
    })
}

// Example function for BER testing - you can modify this
#[allow(dead_code)]
fn analyze_payload_for_ber(payload: &[u8]) {
    // Example BER analysis - count bit errors, calculate error rate, etc.
    let total_bits = payload.len() * 8;
    let mut error_count = 0;

    // Simple example: count transitions that might indicate errors
    // In real BER testing, you'd compare against a known pattern
    for window in payload.windows(2) {
        let transitions = (window[0] ^ window[1]).count_ones();
        if transitions > 4 {
            // Arbitrary threshold for demo
            error_count += 1;
        }
    }

    if total_bits > 0 {
        let ber = error_count as f64 / total_bits as f64;
        if ber > 0.001 {
            // Only print if BER is significant
            println!(
                "Estimated BER: {:.2e} ({} errors in {} bits)",
                ber, error_count, total_bits
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_size() {
        let request = build_telemetry_request(TM_CHANNEL_C, PERMANENT_FLOW);
        assert_eq!(request.len(), 64);
    }

    #[test]
    fn test_request_structure() {
        let request = build_telemetry_request(TM_CHANNEL_C, PERMANENT_FLOW);

        // Check start marker
        let start = u32::from_be_bytes([request[0], request[1], request[2], request[3]]);
        assert_eq!(start, START_MARKER);

        // Check size
        let size = u32::from_be_bytes([request[4], request[5], request[6], request[7]]);
        assert_eq!(size, TM_REQUEST_SIZE);

        // Check channel
        let channel = u32::from_be_bytes([request[12], request[13], request[14], request[15]]);
        assert_eq!(channel, TM_CHANNEL_C);

        // Check end marker
        let end_pos = request.len() - 4;
        let end = i32::from_be_bytes([
            request[end_pos],
            request[end_pos + 1],
            request[end_pos + 2],
            request[end_pos + 3],
        ]);
        assert_eq!(end, END_MARKER);
    }
}
