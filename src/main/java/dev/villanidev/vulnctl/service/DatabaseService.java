package dev.villanidev.vulnctl.service;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.agroal.api.AgroalDataSource;
import dev.villanidev.vulnctl.client.SysdigClient.SysdigFinding;
import dev.villanidev.vulnctl.model.FindingRow;
import dev.villanidev.vulnctl.util.Fingerprint;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

@ApplicationScoped
public class DatabaseService {

    public static final String STATUS_NEW = "NEW";
    public static final String STATUS_PRE_TRIAGE = "PRE_TRIAGE";
    public static final String STATUS_NOTIFIED = "NOTIFIED";

    public static final String OWNER_PENDING = "PENDING";
    public static final String OWNER_RESOLVED = "RESOLVED";
    public static final String OWNER_NEEDS_OWNER = "NEEDS_OWNER";

    @Inject
    AgroalDataSource dataSource;

    public void init() {
        exec("""
                CREATE TABLE IF NOT EXISTS findings (
                  fingerprint TEXT PRIMARY KEY,
                  image TEXT NOT NULL,
                  cve TEXT NOT NULL,
                  package_name TEXT,
                  package_version TEXT,
                  severity TEXT NOT NULL,
                  fix_version TEXT,
                  first_seen TEXT NOT NULL DEFAULT (datetime('now')),
                  ticket_key TEXT,
                  owner_email TEXT,
                  owner_account_id TEXT,
                  owner_status TEXT NOT NULL DEFAULT 'PENDING',
                  status TEXT NOT NULL DEFAULT 'NEW',
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                )""");
        exec("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)");
        exec("""
                CREATE TABLE IF NOT EXISTS owners_cache (
                  email TEXT PRIMARY KEY,
                  jira_account_id TEXT,
                  resolved_at TEXT NOT NULL DEFAULT (datetime('now'))
                )""");
    }

    public int upsertFindings(List<SysdigFinding> findings) {
        String sql = """
                INSERT OR IGNORE INTO findings
                  (fingerprint, image, cve, package_name, package_version, severity, fix_version)
                VALUES (?, ?, ?, ?, ?, ?, ?)""";
        int inserted = 0;
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            for (SysdigFinding f : findings) {
                if (f.image() == null || f.cve() == null || f.severity() == null) {
                    continue;
                }
                ps.setString(1, Fingerprint.finding(f.image(), f.cve(),
                        f.packageName(), f.packageVersion(), f.severity()));
                ps.setString(2, f.image());
                ps.setString(3, f.cve());
                ps.setString(4, f.packageName());
                ps.setString(5, f.packageVersion());
                ps.setString(6, f.severity());
                ps.setString(7, f.fixVersion());
                inserted += ps.executeUpdate();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao gravar findings no SQLite", e);
        }
        return inserted;
    }

    public Set<String> existingFingerprints() {
        Set<String> result = new HashSet<>();
        try (Connection conn = dataSource.getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT fingerprint FROM findings")) {
            while (rs.next()) {
                result.add(rs.getString(1));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao ler fingerprints", e);
        }
        return result;
    }

    public List<FindingRow> findByStatus(String... statuses) {
        List<String> statusList = List.of(statuses);
        String placeholders = String.join(",", java.util.Collections.nCopies(statusList.size(), "?"));
        String sql = "SELECT fingerprint, image, cve, package_name, package_version, severity, fix_version, "
                + "ticket_key, owner_email, owner_account_id, owner_status, status "
                + "FROM findings WHERE status IN (" + placeholders + ") ORDER BY cve, severity DESC, image";
        List<FindingRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            for (int i = 0; i < statusList.size(); i++) {
                ps.setString(i + 1, statusList.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(mapRow(rs));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao consultar findings", e);
        }
        return rows;
    }

    public List<FindingRow> findPendingForOwners() {
        String sql = "SELECT fingerprint, image, cve, package_name, package_version, severity, fix_version, "
                + "ticket_key, owner_email, owner_account_id, owner_status, status "
                + "FROM findings WHERE status = ? AND owner_status = ? ORDER BY image";
        List<FindingRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, STATUS_NEW);
            ps.setString(2, OWNER_PENDING);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(mapRow(rs));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao consultar findings pendentes de owner", e);
        }
        return rows;
    }

    public void updateOwner(String fingerprint, String ownerEmail, String ownerStatus) {
        execUpdate("UPDATE findings SET owner_email = ?, owner_status = ?, updated_at = datetime('now') "
                + "WHERE fingerprint = ?", ps -> {
            ps.setString(1, ownerEmail);
            ps.setString(2, ownerStatus);
            ps.setString(3, fingerprint);
        });
    }

    public void markTicketed(List<String> fingerprints, String ticketKey) {
        String placeholders = String.join(",", java.util.Collections.nCopies(fingerprints.size(), "?"));
        execUpdate("UPDATE findings SET ticket_key = ?, status = ?, updated_at = datetime('now') "
                + "WHERE fingerprint IN (" + placeholders + ")", ps -> {
            ps.setString(1, ticketKey);
            ps.setString(2, STATUS_PRE_TRIAGE);
            for (int i = 0; i < fingerprints.size(); i++) {
                ps.setString(3 + i, fingerprints.get(i));
            }
        });
    }

    public void markNotified(List<String> fingerprints) {
        String placeholders = String.join(",", java.util.Collections.nCopies(fingerprints.size(), "?"));
        execUpdate("UPDATE findings SET status = ?, updated_at = datetime('now') "
                + "WHERE fingerprint IN (" + placeholders + ")", ps -> {
            ps.setString(1, STATUS_NOTIFIED);
            for (int i = 0; i < fingerprints.size(); i++) {
                ps.setString(2 + i, fingerprints.get(i));
            }
        });
    }

    public String cachedAccountId(String email) {
        String sql = "SELECT jira_account_id FROM owners_cache WHERE email = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, email);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return rs.getString(1);
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao consultar cache de owners", e);
        }
        return null;
    }

    public void cacheAccountId(String email, String accountId) {
        execUpdate("INSERT INTO owners_cache(email, jira_account_id) VALUES (?, ?) "
                + "ON CONFLICT(email) DO UPDATE SET jira_account_id = excluded.jira_account_id, "
                + "resolved_at = datetime('now')", ps -> {
            ps.setString(1, email);
            ps.setString(2, accountId);
        });
    }

    private FindingRow mapRow(ResultSet rs) throws SQLException {
        return new FindingRow(
                rs.getString("fingerprint"),
                rs.getString("image"),
                rs.getString("cve"),
                rs.getString("package_name"),
                rs.getString("package_version"),
                rs.getString("severity"),
                rs.getString("fix_version"),
                rs.getString("ticket_key"),
                rs.getString("owner_email"),
                rs.getString("owner_account_id"),
                rs.getString("owner_status"),
                rs.getString("status"));
    }

    private interface Binder {
        void bind(PreparedStatement ps) throws SQLException;
    }

    private void execUpdate(String sql, Binder binder) {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            binder.bind(ps);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao atualizar findings", e);
        }
    }

    private void exec(String sql) {
        try (Connection conn = dataSource.getConnection();
             Statement st = conn.createStatement()) {
            st.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException("Falha ao inicializar schema", e);
        }
    }
}
