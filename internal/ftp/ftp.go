// Package ftp implements the small subset of FTP needed to upload backups.
package ftp

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type client struct {
	conn      net.Conn
	r         *bufio.Reader
	host      string
	useTLS    bool
	tlsConfig *tls.Config
}

// Upload stores localPath in the remote directory and optionally keeps only
// the newest keep auth-*.db files. TLS is mandatory unless useTLS is false;
// explicit FTPS (AUTH TLS + PROT P) is used.
func Upload(host string, port int, user, pass, dir, localPath string, keep int, useTLS bool) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("FTP host is empty")
	}
	if port <= 0 {
		port = 21
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 20*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	c := &client{conn: conn, r: bufio.NewReader(conn), host: host, useTLS: useTLS}
	defer c.conn.Close()

	if _, err := c.expect(220); err != nil {
		return err
	}
	if useTLS {
		c.tlsConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if _, err := c.cmd("AUTH TLS", 234); err != nil {
			return fmt.Errorf("FTP server does not support TLS (FTPS): %w", err)
		}
		tc := tls.Client(conn, c.tlsConfig)
		_ = tc.SetDeadline(time.Now().Add(10 * time.Minute))
		if err := tc.Handshake(); err != nil {
			return fmt.Errorf("FTP TLS handshake: %w", err)
		}
		c.conn = tc
		c.r = bufio.NewReader(tc)
		if _, err := c.cmd("PBSZ 0", 200); err != nil {
			return err
		}
		if _, err := c.cmd("PROT P", 200); err != nil {
			return err
		}
	}
	if strings.TrimSpace(user) == "" {
		user = "anonymous"
	}
	code, err := c.cmd("USER "+user, 230, 331)
	if err != nil {
		return err
	}
	if code == 331 {
		if _, err := c.cmd("PASS "+pass, 230, 202); err != nil {
			return err
		}
	}
	if _, err := c.cmd("TYPE I", 200); err != nil {
		return err
	}
	if err := c.cwd(dir); err != nil {
		return err
	}
	name := path.Base(strings.ReplaceAll(localPath, "\\", "/"))
	if err := c.stor(name, localPath); err != nil {
		return err
	}
	if keep > 0 {
		c.prune(keep)
	}
	_, _ = c.cmd("QUIT", 221)
	return nil
}

func (c *client) cmd(line string, ok ...int) (int, error) {
	code, msg, err := c.cmdRaw(line)
	if err != nil {
		return code, err
	}
	for _, want := range ok {
		if code == want {
			return code, nil
		}
	}
	verb := line
	if fields := strings.Fields(line); len(fields) > 0 {
		verb = fields[0]
	}
	return code, fmt.Errorf("FTP %s: %d %s", verb, code, msg)
}

func (c *client) cmdRaw(line string) (int, string, error) {
	if _, err := c.conn.Write([]byte(line + "\r\n")); err != nil {
		return 0, "", err
	}
	return c.read()
}

func (c *client) expect(ok ...int) (int, error) {
	code, msg, err := c.read()
	if err != nil {
		return code, err
	}
	for _, want := range ok {
		if code == want {
			return code, nil
		}
	}
	return code, fmt.Errorf("FTP: %d %s", code, msg)
}

func (c *client) read() (int, string, error) {
	line, err := c.r.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("short FTP response")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, fmt.Errorf("bad FTP response: %s", line)
	}
	msg := line
	if len(line) > 3 && line[3] == '-' {
		for {
			next, err := c.r.ReadString('\n')
			if err != nil {
				return code, msg, err
			}
			next = strings.TrimRight(next, "\r\n")
			msg += "\n" + next
			if len(next) >= 4 && next[:3] == line[:3] && next[3] == ' ' {
				break
			}
		}
	}
	return code, msg, nil
}

func (c *client) cwd(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" || dir == "/" {
		return nil
	}
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		if part == "" {
			continue
		}
		if _, err := c.cmd("CWD "+part, 250); err != nil {
			if _, err2 := c.cmd("MKD "+part, 257); err2 != nil {
				return err
			}
			if _, err3 := c.cmd("CWD "+part, 250); err3 != nil {
				return err3
			}
		}
	}
	return nil
}

func (c *client) passive() (net.Conn, error) {
	code, msg, err := c.cmdRaw("EPSV")
	if err == nil && code == 229 {
		start, end := strings.Index(msg, "("), strings.Index(msg, ")")
		if start >= 0 && end > start {
			parts := strings.Split(msg[start+1:end], "|")
			if len(parts) >= 4 {
				if port, perr := strconv.Atoi(parts[3]); perr == nil && port > 0 {
					return c.dialData(c.host, port)
				}
			}
		}
	}
	code, msg, err = c.cmdRaw("PASV")
	if err != nil {
		return nil, err
	}
	if code != 227 {
		return nil, fmt.Errorf("FTP PASV: %d %s", code, msg)
	}
	start, end := strings.Index(msg, "("), strings.Index(msg, ")")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("bad PASV response: %s", msg)
	}
	parts := strings.Split(msg[start+1:end], ",")
	if len(parts) != 6 {
		return nil, fmt.Errorf("bad PASV response: %s", msg)
	}
	nums := make([]int, 6)
	for i := range parts {
		nums[i], _ = strconv.Atoi(strings.TrimSpace(parts[i]))
	}
	host := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	port := nums[4]*256 + nums[5]
	return c.dialData(host, port)
}

func (c *client) dialData(host string, port int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 20*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	return conn, nil
}

func (c *client) wrapData(conn net.Conn) (net.Conn, error) {
	if !c.useTLS {
		return conn, nil
	}
	tc := tls.Client(conn, c.tlsConfig)
	_ = tc.SetDeadline(time.Now().Add(10 * time.Minute))
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("FTP data TLS handshake: %w", err)
	}
	return tc, nil
}

func (c *client) stor(name, localPath string) error {
	data, err := c.passive()
	if err != nil {
		return err
	}
	if _, err := c.conn.Write([]byte("STOR " + name + "\r\n")); err != nil {
		data.Close()
		return err
	}
	code, msg, err := c.read()
	if err != nil {
		data.Close()
		return err
	}
	if code != 150 && code != 125 {
		data.Close()
		return fmt.Errorf("FTP STOR: %d %s", code, msg)
	}
	data, err = c.wrapData(data)
	if err != nil {
		return err
	}
	f, err := os.Open(localPath)
	if err != nil {
		data.Close()
		return err
	}
	_, copyErr := io.Copy(data, f)
	f.Close()
	data.Close()
	if copyErr != nil {
		return copyErr
	}
	code, msg, err = c.read()
	if err != nil {
		return err
	}
	if code != 226 && code != 250 {
		return fmt.Errorf("FTP STOR finish: %d %s", code, msg)
	}
	return nil
}

func (c *client) list() ([]string, error) {
	data, err := c.passive()
	if err != nil {
		return nil, err
	}
	if _, err := c.conn.Write([]byte("NLST\r\n")); err != nil {
		data.Close()
		return nil, err
	}
	code, msg, err := c.read()
	if err != nil {
		data.Close()
		return nil, err
	}
	if code != 150 && code != 125 {
		data.Close()
		return nil, fmt.Errorf("FTP NLST: %d %s", code, msg)
	}
	data, err = c.wrapData(data)
	if err != nil {
		return nil, err
	}
	var names []string
	sc := bufio.NewScanner(data)
	for sc.Scan() {
		if n := strings.TrimSpace(sc.Text()); n != "" {
			names = append(names, n)
		}
	}
	data.Close()
	if _, _, err := c.read(); err != nil {
		return nil, err
	}
	return names, nil
}

func (c *client) prune(keep int) {
	names, err := c.list()
	if err != nil {
		return
	}
	var files []string
	for _, n := range names {
		base := path.Base(strings.ReplaceAll(n, "\\", "/"))
		if strings.HasPrefix(base, "auth-") && strings.HasSuffix(base, ".db") {
			files = append(files, base)
		}
	}
	sort.Strings(files)
	for len(files) > keep {
		_, _ = c.cmd("DELE "+files[0], 250)
		files = files[1:]
	}
}
