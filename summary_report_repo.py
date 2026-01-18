# Security Log Classifier - Beginner Version

# Read the log file
file = open("logins.txt", "r")
lines = file.readlines()
file.close()

print("Loaded", len(lines), "login records")

# Counters
total_attempts = 0
successful_logins = 0
failed_logins = 0
internal_ips = 0
external_ips = 0

# Lists
users = []
ips = []
results = []

# Track failed login counts in dictionary
failed_attempts = {}

# Process each line in the file into 3 parts
for line in lines:
    parts = line.strip().split()

    # Skip invalid lines
    if len(parts) != 3:
        continue

    user = parts[0]
    ip = parts[1]
    result = parts[2]

    # Store values aka add to list
    users.append(user)
    ips.append(ip)
    results.append(result)

    total_attempts += 1

    # Count success vs failure
    if result == "SUCCESS":
        successful_logins += 1
    else:
        failed_logins += 1

        key = user + " " + ip
        if key in failed_attempts:
            failed_attempts[key] += 1
        else:
            failed_attempts[key] = 1

    # Classify IP address
    if ip.startswith("10.") or ip.startswith("192.168."):
        internal_ips += 1
    else:
        external_ips += 1

# Print summary report
print("\n--- Security Log Summary ---")
print("Total login attempts:", total_attempts)
print("Successful logins:", successful_logins)
print("Failed logins:", failed_logins)
print("Internal IPs:", internal_ips)
print("External IPs:", external_ips)

# Brute-force detection (stretch goal)
print("\n--- Possible Brute Force Activity ---")
found_alert = False

for key in failed_attempts:
    if failed_attempts[key] >= 3:
        print(key, "had", failed_attempts[key], "failed logins")
        found_alert = True

if not found_alert:
    print("No brute-force patterns detected")

# Write summary to a file (stretch goal)
output = open("summary.txt", "w")
output.write("Security Log Summary\n")
output.write("Total login attempts: " + str(total_attempts) + "\n")
output.write("Successful logins: " + str(successful_logins) + "\n")
output.write("Failed logins: " + str(failed_logins) + "\n")
output.write("Internal IPs: " + str(internal_ips) + "\n")
output.write("External IPs: " + str(external_ips) + "\n")
output.close()

print("\nSummary written to summary.txt")
