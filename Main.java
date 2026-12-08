
import java.io.*;
import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.time.temporal.ChronoField;
import java.util.*;
import java.util.regex.*;

public class Main {

    static class LogEntry {
        LocalDateTime time;
        String username;
        String ip;

        LogEntry(LocalDateTime time, String username, String ip) {
            this.time = time;
            this.username = username;
            this.ip = ip;
        }
    }

    public static void main(String[] args) {

        String filePath = "logs/auth.log";

        DateTimeFormatter formatter = new DateTimeFormatterBuilder()
                .appendPattern("MMM dd HH:mm:ss")
                .parseDefaulting(ChronoField.YEAR, 2026)
                .toFormatter(Locale.ENGLISH);

        Pattern pattern = Pattern.compile(
            "^(\\w+\\s+\\d+\\s+\\d{2}:\\d{2}:\\d{2}).*Failed password for (?:invalid user )?(\\S+) from ([0-9.]+)"
        );

        Map<String, Integer> ipCounts = new HashMap<>();
        Map<String, Integer> usernameCounts = new HashMap<>();
        Map<String, Integer> pairCounts = new HashMap<>();

        List<LogEntry> entries = new ArrayList<>();

        System.out.println("========================================");
        System.out.println("   AUTHENTICATION LOG FAILURE MONITOR");
        System.out.println("========================================");

        try (BufferedReader reader = Files.newBufferedReader(
                Paths.get(filePath))) {

            String line;

            while ((line = reader.readLine()) != null) {

                Matcher matcher = pattern.matcher(line);

                if (matcher.find()) {

                    String timestamp = matcher.group(1);
                    String username = matcher.group(2);
                    String ip = matcher.group(3);

                    LocalDateTime time =
                        LocalDateTime.parse(timestamp, formatter);

                    LogEntry entry =
                        new LogEntry(time, username, ip);

                    entries.add(entry);

                    ipCounts.put(ip,
                        ipCounts.getOrDefault(ip, 0) + 1);

                    usernameCounts.put(username,
                        usernameCounts.getOrDefault(username, 0) + 1);

                    String key = ip + " -> " + username;

                    pairCounts.put(key,
                        pairCounts.getOrDefault(key, 0) + 1);
                }
            }

        } catch (IOException e) {
            System.out.println("Error reading log file: " + e.getMessage());
            return;
        } catch (DateTimeParseException e) {
            System.out.println("Date parsing error: " + e.getMessage());
            return;
        }

        // Total failed login attempts
        System.out.println("\nTotal Failed Login Attempts: "
                + entries.size());

        // IP analysis
        System.out.println("\n========== IP ADDRESS ANALYSIS ==========");

        for (Map.Entry<String, Integer> item : ipCounts.entrySet()) {

            int count = item.getValue();
            String severity;

            if (count >= 5) {
                severity = "HIGH";
            } else if (count >= 3) {
                severity = "MEDIUM";
            } else {
                severity = "LOW";
            }

            System.out.println(
                item.getKey() + " | Attempts: " + count
                + " | Severity: " + severity
            );
        }

        // Username analysis
        System.out.println("\n========== USERNAME ANALYSIS ==========");

        for (Map.Entry<String, Integer> item :
                usernameCounts.entrySet()) {

            System.out.println(
                item.getKey() + " | Attempts: " + item.getValue()
            );
        }

        // IP and username analysis
        System.out.println("\n========== IP + USERNAME ANALYSIS ==========");

        for (Map.Entry<String, Integer> item :
                pairCounts.entrySet()) {

            System.out.println(
                item.getKey() + " | Attempts: " + item.getValue()
            );
        }

        // Off-hours detection
        System.out.println("\n========== OFF-HOURS ACTIVITY ==========");

        boolean offHoursFound = false;

        for (LogEntry entry : entries) {

            int hour = entry.time.getHour();

            if (hour < 6 || hour >= 22) {

                offHoursFound = true;

                System.out.println(
                    "WARNING: " + entry.ip
                    + " | User: " + entry.username
                    + " | Time: " + entry.time
                );
            }
        }

        if (!offHoursFound) {
            System.out.println("No off-hours attempts detected.");
        }

        // Rapid attempts detection
        System.out.println("\n========== RAPID ATTEMPT DETECTION ==========");

        Map<String, List<LogEntry>> groupedEntries = new HashMap<>();

        for (LogEntry entry : entries) {

            String key = entry.ip + " -> " + entry.username;

            groupedEntries
                .computeIfAbsent(key, k -> new ArrayList<>())
                .add(entry);
        }

        boolean rapidFound = false;

        for (Map.Entry<String, List<LogEntry>> item :
                groupedEntries.entrySet()) {

            List<LogEntry> group = item.getValue();

            group.sort(Comparator.comparing(e -> e.time));

            int maxAttempts = 0;
            int start = 0;

            for (int end = 0; end < group.size(); end++) {

                while (Duration.between(
                        group.get(start).time,
                        group.get(end).time
                    ).getSeconds() > 10) {

                    start++;
                }

                maxAttempts = Math.max(
                    maxAttempts, end - start + 1
                );
            }

            if (maxAttempts >= 3) {

                rapidFound = true;

                System.out.println(
                    "HIGH ALERT: " + item.getKey()
                    + " | " + maxAttempts
                    + " attempts within a 10-second window"
                );
            }
        }

        if (!rapidFound) {
            System.out.println("No rapid attempts detected.");
        }

        System.out.println("\n========================================");
        System.out.println("          ANALYSIS COMPLETED");
        System.out.println("========================================");
    }
}
