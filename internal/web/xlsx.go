package web

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// writeXLSX writes a minimal but valid Office Open XML workbook. It avoids an
// external dependency while still producing a real .xlsx file that Excel,
// LibreOffice and Google Sheets can open.
func writeXLSX(w io.Writer, sheetName string, headers []string, rows [][]any) error {
	name := strings.TrimSpace(sheetName)
	if name == "" {
		name = "Sessions"
	}
	if len([]rune(name)) > 31 {
		name = string([]rune(name)[:31])
	}
	name = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\`, r) {
			return '-'
		}
		return r
	}, name)

	zw := zip.NewWriter(w)
	write := func(path, body string) error {
		f, err := zw.Create(path)
		if err != nil {
			return err
		}
		_, err = io.WriteString(f, body)
		return err
	}

	if err := write("[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>`); err != nil {
		return err
	}
	if err := write("_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`); err != nil {
		return err
	}
	var wb bytes.Buffer
	wb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="`)
	xml.EscapeText(&wb, []byte(name))
	wb.WriteString(`" sheetId="1" r:id="rId1"/></sheets></workbook>`)
	if err := write("xl/workbook.xml", wb.String()); err != nil {
		return err
	}
	if err := write("xl/_rels/workbook.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`); err != nil {
		return err
	}
	if err := write("xl/styles.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="1"><fill><patternFill patternType="none"/></fill></fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
</styleSheet>`); err != nil {
		return err
	}

	var sheet bytes.Buffer
	sheet.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	if len(headers) > 0 {
		sheet.WriteString(`<cols>`)
		for i := range headers {
			width := 18
			if i == len(headers)-1 {
				width = 42
			}
			sheet.WriteString(`<col min="` + strconv.Itoa(i+1) + `" max="` + strconv.Itoa(i+1) + `" width="` + strconv.Itoa(width) + `" customWidth="1"/>`)
		}
		sheet.WriteString(`</cols>`)
	}
	sheet.WriteString(`<sheetData>`)
	writeRow := func(rowNum int, cells []any, style int) {
		sheet.WriteString(`<row r="` + strconv.Itoa(rowNum) + `">`)
		for i, value := range cells {
			ref := xlsxColumn(i) + strconv.Itoa(rowNum)
			switch v := value.(type) {
			case nil:
				continue
			case int:
				sheet.WriteString(`<c r="` + ref + `"><v>` + strconv.Itoa(v) + `</v></c>`)
			case int64:
				sheet.WriteString(`<c r="` + ref + `"><v>` + strconv.FormatInt(v, 10) + `</v></c>`)
			case float64:
				sheet.WriteString(`<c r="` + ref + `"><v>` + strconv.FormatFloat(v, 'f', -1, 64) + `</v></c>`)
			default:
				sheet.WriteString(`<c r="` + ref + `" t="inlineStr"`)
				if style > 0 {
					sheet.WriteString(` s="` + strconv.Itoa(style) + `"`)
				}
				sheet.WriteString(`><is><t xml:space="preserve">`)
				xml.EscapeText(&sheet, []byte(fmt.Sprint(v)))
				sheet.WriteString(`</t></is></c>`)
			}
		}
		sheet.WriteString(`</row>`)
	}
	headerCells := make([]any, len(headers))
	for i, h := range headers {
		headerCells[i] = h
	}
	writeRow(1, headerCells, 1)
	for i, row := range rows {
		writeRow(i+2, row, 0)
	}
	sheet.WriteString(`</sheetData></worksheet>`)
	if err := write("xl/worksheets/sheet1.xml", sheet.String()); err != nil {
		return err
	}
	return zw.Close()
}

func xlsxColumn(i int) string {
	name := ""
	for i >= 0 {
		name = string(rune('A'+i%26)) + name
		i = i/26 - 1
	}
	return name
}
