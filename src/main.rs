use anyhow::{Context, Result};
use chrono::{Duration, Local};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use sha2::Sha256;
use std::fs::File;
use std::io::{self, BufRead};
use std::path::Path;
use tokio::time;

// --- JSON Response Structures ---
#[derive(Deserialize, Debug)]
struct RefreshResponse {
    timestamp: String,
    data: RefreshTokenData,
}

#[derive(Deserialize, Debug)]
struct RefreshTokenData {
    token: String,
}

// --- Signature Logic ---
type HmacSha256 = Hmac<Sha256>;

fn generate_sign(url: &str, timestamp: &str, secret: &str) -> String {
    // 1. Construct the message string exactly as the Python f-string did
    // Note: Python's f'{...}' converts the timestamp to string automatically.
    let message = format!(
        "{}{}{{\"platform\":\"3\",\"timestamp\":\"{}\",\"dId\":\"\",\"vName\":\"1.0.0\"}}",
        url, timestamp, timestamp
    );

    // 2. HMAC-SHA256
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(message.as_bytes());
    let hmac_result = mac.finalize().into_bytes();

    // Python .hexdigest() returns a hex string
    let hmac_hex_str = hex::encode(hmac_result);

    // 3. MD5 of the HMAC Hex String
    let md5_result = md5::compute(hmac_hex_str.as_bytes()).0;

    // Return the final hex digest
    hex::encode(md5_result)
}

// --- Worker Function ---
async fn process_cred(client: &reqwest::Client, cred: &str) -> Result<()> {
    let cred = cred.trim();
    if cred.is_empty() {
        return Ok(());
    }

    println!("Processing cred: {}...", &cred[0..5]); // Log partial cred for privacy

    // 1. Get Refresh Token
    let refresh_url = "https://zonai.skport.com/web/v1/auth/refresh";
    let refresh_res = client.get(refresh_url).send().await?;

    if refresh_res.status() != 200 {
        println!(
            "  - Failed to refresh token. Status: {}",
            refresh_res.status()
        );
        return Ok(());
    }

    let refresh_data: RefreshResponse = refresh_res
        .json()
        .await
        .context("Failed to parse refresh JSON")?;

    let timestamp = refresh_data.timestamp;
    let secret = refresh_data.data.token;

    // 2. Calculate Signature
    let endpoint = "/web/v1/game/endfield/attendance";
    let sign = generate_sign(endpoint, &timestamp, &secret);

    // 3. Construct Headers
    let mut headers = HeaderMap::new();
    headers.insert(
        "User-Agent",
        HeaderValue::from_static(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) Gecko/20100101 Firefox/147.0",
        ),
    );
    headers.insert("Accept", HeaderValue::from_static("*/*"));
    headers.insert(
        "Accept-Language",
        HeaderValue::from_static("en-US,en;q=0.9"),
    );
    headers.insert(
        "Referer",
        HeaderValue::from_static("https://game.skport.com/"),
    );
    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    headers.insert("sk-language", HeaderValue::from_static("en"));
    headers.insert("sk-game-role", HeaderValue::from_static("3_6249586185_3")); // Note: Hardcoded as per original
    headers.insert("platform", HeaderValue::from_static("3"));
    headers.insert("vName", HeaderValue::from_static("1.0.0"));
    headers.insert(
        "Origin",
        HeaderValue::from_static("https://game.skport.com"),
    );
    headers.insert("Connection", HeaderValue::from_static("keep-alive"));
    headers.insert("Sec-Fetch-Dest", HeaderValue::from_static("empty"));
    headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("cors"));
    headers.insert("Sec-Fetch-Site", HeaderValue::from_static("same-site"));

    // Dynamic Headers
    headers.insert("cred", HeaderValue::from_str(cred)?);
    headers.insert("timestamp", HeaderValue::from_str(&timestamp)?);
    headers.insert("sign", HeaderValue::from_str(&sign)?);

    // 4. Send Attendance POST
    let post_url = format!("https://zonai.skport.com{}", endpoint);
    let response = client.post(&post_url).headers(headers).send().await?;

    println!("  - Response Status: {}", response.status());
    // Print body text for verification
    let text = response.text().await?;
    println!("  - Body: {}", text);

    Ok(())
}

fn read_creds_from_file(filename: &str) -> Result<Vec<String>> {
    let path = Path::new(filename);
    let file = File::open(path).context(format!("Could not open file: {}", filename))?;
    let reader = io::BufReader::new(file);

    let mut creds = Vec::new();
    for line in reader.lines() {
        if let Ok(l) = line {
            if !l.trim().is_empty() {
                creds.push(l);
            }
        }
    }
    Ok(creds)
}

async fn run_tasks() {
    println!("--- Starting Batch Execution ---");
    let client = reqwest::Client::new();

    match read_creds_from_file("creds.txt") {
        Ok(creds) => {
            if creds.is_empty() {
                println!("Warning: creds.txt is empty.");
            }
            for cred in creds {
                if let Err(e) = process_cred(&client, &cred).await {
                    eprintln!("Error processing cred: {:?}", e);
                }
                // Small delay between requests to be polite
                time::sleep(time::Duration::from_secs(1)).await;
            }
        }
        Err(e) => eprintln!("Error reading creds file: {:?}", e),
    }
    println!("--- Batch Execution Finished ---");
}

#[tokio::main]
async fn main() {
    // 1. Run immediately on startup
    run_tasks().await;

    // 2. Schedule loop
    loop {
        let now = Local::now();
        // Calculate target time: Today at 18:00
        let mut target = now
            .date_naive()
            .and_hms_opt(18, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap();

        // If today's 18:00 has already passed, schedule for tomorrow
        if now > target {
            target = target + Duration::days(1);
        }

        let duration_until_run = target - now;

        // Convert to std::time::Duration for tokio sleep
        // (safe unwrap because target is always in future here)
        let sleep_duration = duration_until_run.to_std().unwrap();

        println!(
            "Next run scheduled for: {} (in {:.1} hours)",
            target,
            duration_until_run.num_minutes() as f64 / 60.0
        );

        // Sleep until the scheduled time
        time::sleep(sleep_duration).await;

        // Run the task
        run_tasks().await;
    }
}
