from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.chart import BarChart, DoughnutChart, PieChart, LineChart, Reference
from openpyxl.chart.series import DataPoint

NAVY   = "00338D"
BLUE   = "0061A8"
COBALT = "00B8F5"
GREEN  = "43B02A"
AMBER  = "EAAA00"
RED    = "C00000"
LGREY  = "D6DCE4"
MGREY  = "8EA9C1"
DGREY  = "404040"
WHITE  = "FFFFFF"
OFFWHT = "F2F5FA"

SEVERITY_COLORS = {
    "Critical": RED, "High": RED, "Medium": AMBER,
    "Low": GREEN, "Info": COBALT, "None": GREEN,
    "Warning": AMBER, "Error": RED, "Debug": MGREY,
}

STATUS_COLORS = {
    "Good": GREEN, "Monitor": AMBER, "Action": RED,
    "UP": GREEN, "DOWN": RED, "UNKNOWN": MGREY,
    "Open": RED, "Closed": GREEN,
    "Current": GREEN, "Behind": AMBER,
    "Business Critical": GREEN, "Non-Business": AMBER,
    "Blocked": RED, "Infrastructure": BLUE, "Security": COBALT,
}


def solid(hex_):
    return PatternFill("solid", fgColor=hex_)


def f(bold=False, color=DGREY, sz=10, italic=False, white=False):
    return Font(name="Arial", bold=bold, color=WHITE if white else color, size=sz, italic=italic)


def al(h="left", v="center", wrap=False):
    return Alignment(horizontal=h, vertical=v, wrap_text=wrap)


def thin_border():
    s = Side(style="thin", color=LGREY)
    return Border(left=s, right=s, top=s, bottom=s)


def write(ws, row, col, value, bold=False, color=DGREY, sz=10, bg=WHITE,
          align="left", italic=False, border=True, wrap=False, fmt=None):
    c = ws.cell(row=row, column=col, value=value)
    c.font = Font(name="Arial", bold=bold, color=color, size=sz, italic=italic)
    c.fill = solid(bg)
    c.alignment = Alignment(horizontal=align, vertical="center", wrap_text=wrap)
    if border:
        c.border = thin_border()
    if fmt:
        c.number_format = fmt
    return c


def header(ws, row, labels, bg=NAVY, fg=WHITE, sz=10):
    for i, lbl in enumerate(labels, 1):
        write(ws, row, i, lbl, bold=True, color=fg, bg=bg, align="center", sz=sz)
    ws.row_dimensions[row].height = 18


def kpi_tile(ws, label_row, value_row, col, label, value, color, label_sz=9, val_sz=22, span=2):
    end = col + span - 1
    ws.merge_cells(start_row=label_row, start_column=col, end_row=label_row, end_column=end)
    h = ws.cell(label_row, col, label)
    h.font = Font(name="Arial", bold=True, color=WHITE, size=label_sz)
    h.fill = solid(color)
    h.alignment = al("center")
    ws.merge_cells(start_row=value_row, start_column=col, end_row=value_row, end_column=end)
    v = ws.cell(value_row, col, value)
    v.font = Font(name="Arial", bold=True, color=WHITE, size=val_sz)
    v.fill = solid(color)
    v.alignment = al("center")


def section_title(ws, row, col, text, sz=11, color=NAVY):
    c = ws.cell(row=row, column=col, value=text)
    c.font = Font(name="Arial", bold=True, color=color, size=sz)
    ws.row_dimensions[row].height = 20


def subtitle(ws, row, col, text):
    c = ws.cell(row=row, column=col, value=text)
    c.font = Font(name="Arial", italic=True, color=MGREY, size=9)


def color_tag(ws, row, col, value, color_map=None):
    color_map = color_map or STATUS_COLORS
    hex_ = color_map.get(value, MGREY)
    fg = WHITE if hex_ not in (LGREY, OFFWHT) else DGREY
    c = ws.cell(row=row, column=col, value=value)
    c.font = Font(name="Arial", bold=True, color=fg, size=9)
    c.fill = solid(hex_)
    c.alignment = al("center")
    c.border = thin_border()


def bar_chart(ws, anchor, data_ref, cat_ref, title, w=14, h=9, color=NAVY,
              horizontal=False, stacked=False):
    ch = BarChart()
    ch.type = "bar" if horizontal else "col"
    ch.grouping = "stacked" if stacked else "clustered"
    ch.title = title
    ch.style = 10
    ch.width = w
    ch.height = h
    ch.add_data(data_ref, titles_from_data=True)
    ch.set_categories(cat_ref)
    if ch.series:
        ch.series[0].graphicalProperties.solidFill = color
    ws.add_chart(ch, anchor)
    return ch


def donut_chart(ws, anchor, data_ref, cat_ref, title, colors=None, w=11, h=9, hole=50):
    ch = DoughnutChart()
    ch.holeSize = hole
    ch.title = title
    ch.style = 10
    ch.width = w
    ch.height = h
    ch.add_data(data_ref, titles_from_data=True)
    ch.set_categories(cat_ref)
    if colors and ch.series:
        for i, hex_ in enumerate(colors):
            pt = DataPoint(idx=i)
            pt.graphicalProperties.solidFill = hex_
            ch.series[0].dPt.append(pt)
    ws.add_chart(ch, anchor)
    return ch


def pie_chart(ws, anchor, data_ref, cat_ref, title, colors=None, w=11, h=9):
    ch = PieChart()
    ch.title = title
    ch.style = 10
    ch.width = w
    ch.height = h
    ch.add_data(data_ref, titles_from_data=True)
    ch.set_categories(cat_ref)
    if colors and ch.series:
        for i, hex_ in enumerate(colors):
            pt = DataPoint(idx=i)
            pt.graphicalProperties.solidFill = hex_
            ch.series[0].dPt.append(pt)
    ws.add_chart(ch, anchor)
    return ch


def set_widths(ws, widths: dict):
    for col, w in widths.items():
        ws.column_dimensions[col].width = w


def freeze(ws, cell="A3"):
    ws.freeze_panes = cell


def hide_gridlines(ws):
    ws.sheet_view.showGridLines = False


def row_bg(index):
    return OFFWHT if index % 2 == 0 else WHITE
