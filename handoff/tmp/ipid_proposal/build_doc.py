from pathlib import Path
from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT

ROOT = Path('/Users/ever727/.codex/.chatgpt-projects/g-p-6ac84c9f1aa481918664d6214be620b1')
OUT = ROOT / 'outputs/IPID侧信道漏洞威胁分析_项目立项书.docx'
OUT.parent.mkdir(parents=True, exist_ok=True)
doc = Document()
sec = doc.sections[0]
sec.page_width = Cm(21)
sec.page_height = Cm(29.7)
sec.top_margin = Cm(1.5)
sec.bottom_margin = Cm(1.5)
sec.left_margin = Cm(1.7)
sec.right_margin = Cm(1.7)

def font_style(style, cn='Songti SC', size=10.5, bold=False):
    style.font.name = 'Times New Roman'
    style.font.size = Pt(size)
    style.font.bold = bold
    style.font.color.rgb = RGBColor(0, 0, 0)
    rf = style.element.get_or_add_rPr().get_or_add_rFonts()
    for key, value in [('ascii', 'Times New Roman'), ('hAnsi', 'Times New Roman'), ('eastAsia', cn)]:
        rf.set(qn('w:'+key), value)
    for key in ['asciiTheme','hAnsiTheme','eastAsiaTheme','cstheme']:
        rf.attrib.pop(qn('w:'+key), None)

normal = doc.styles['Normal']
font_style(normal)
normal.paragraph_format.line_spacing_rule = WD_LINE_SPACING.EXACTLY
normal.paragraph_format.line_spacing = Pt(13.5)
normal.paragraph_format.space_after = Pt(2)
normal.paragraph_format.widow_control = True
normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
font_style(doc.styles['Title'], 'Heiti SC', 17, True)
font_style(doc.styles['Subtitle'], 'Songti SC', 12, True)
font_style(doc.styles['Heading 1'], 'Heiti SC', 11, True)
for style_name in ['Title', 'Subtitle']:
    pf = doc.styles[style_name].paragraph_format
    pf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
    pf.line_spacing = Pt(21 if style_name == 'Title' else 17)
    pf.space_before = Pt(0)
    pf.space_after = Pt(3 if style_name == 'Title' else 7)
    pf.keep_with_next = True
    pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
hpf = doc.styles['Heading 1'].paragraph_format
hpf.space_before = Pt(5)
hpf.space_after = Pt(2)
hpf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
hpf.line_spacing = Pt(14)
hpf.keep_with_next = True

# Disable the document grid so exact Chinese line spacing is predictable.
grid = sec._sectPr.find(qn('w:docGrid'))
if grid is not None:
    sec._sectPr.remove(grid)

def add_text(text='', bold=False, paragraph=None):
    p = paragraph if paragraph is not None else doc.add_paragraph()
    r = p.add_run(text)
    r.bold = bold
    return p

def hyperlink(p, text, url):
    h = OxmlElement('w:hyperlink')
    h.set(qn('r:id'), p.part.relate_to(url, RT.HYPERLINK, is_external=True))
    r = OxmlElement('w:r')
    pr = OxmlElement('w:rPr')
    color = OxmlElement('w:color'); color.set(qn('w:val'),'000000'); pr.append(color)
    u = OxmlElement('w:u'); u.set(qn('w:val'),'single'); pr.append(u)
    r.append(pr)
    t = OxmlElement('w:t'); t.text = text; r.append(t)
    h.append(r); p._p.append(h)

def heading(text):
    return doc.add_paragraph(text, 'Heading 1')

def numbered(n, label, text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.48)
    p.paragraph_format.first_line_indent = Cm(-0.48)
    p.add_run(f'{n}. {label}：').bold = True
    p.add_run(text)
    return p

doc.add_paragraph('网络协议中IPID侧信道漏洞的威胁分析', 'Title')
doc.add_paragraph('项目立项书', 'Subtitle')

heading('一 项目背景')
p = add_text('IPID是IPv4首部中的16位标识字段，主要用于分片重组，其唯一性要求具有特定的通信范围和时间约束，并非所有分组的全局唯一编号。')
hyperlink(p,'RFC 6864','https://www.rfc-editor.org/rfc/rfc6864.html')
p.add_run('明确区分了需要分片标识的报文与无需该标识的原子报文。不同操作系统及其版本可能采用全局计数器、哈希分桶、按连接分配等策略；若不同通信共享可观测状态，攻击者便可能通过IPID变化推断其他通信活动。已有研究揭示了基于IPID的')
hyperlink(p,'TCP连接存在性检测','https://petsymposium.org/popets/2019/popets-2019-0071.php')
p.add_run('和')
hyperlink(p,'连接劫持风险','https://arxiv.org/abs/2008.12981')
p.add_run('。因此，有必要结合实现分析与实验，研究其形成条件、威胁边界及防御方法。')

heading('二 项目目标与研究内容')
numbered(1, '分配机制对比', '调研Linux、Windows、macOS的代表性版本，结合源码、技术资料及抓包结果，分析不同报文类型、目的地址、连接状态和分片标志下的IPID分配规律，形成“系统版本—适用条件—分配机制—安全风险”对照表。')
numbered(2, '安全实验验证', '在隔离、授权的实验网络中，依次开展Idle scan、TCP连接存在性检测和TCP连接劫持实验。记录攻击前提、实验流程及结果，对照真实端口或连接状态，统计成功率、误报率、耗时和探测报文数量；连接劫持以自建测试连接中的可验证数据注入为目标，并分别记录连接中断与数据注入结果。')
numbered(3, '防御效果评估', '讨论减少跨连接共享状态、改进IPID分配、对符合条件的原子报文使用固定值、部署源地址验证等方案，通过对照实验分析其安全收益、性能影响及分片兼容性。')

heading('三 项目难点与特色')
add_text('主要难点包括：系统版本及报文处理路径差异较大，不能将同一操作系统概括为一种固定算法；背景流量、丢包和NAT改写可能干扰观测；TCP连接劫持还受序列号校验及协议栈防护影响，IPID可预测并不意味着必然能够劫持。项目特色在于建立统一测试流程，将机制识别、三类安全实验与防御验证串联，并比较历史受影响版本与已修补版本，明确漏洞的适用条件和失效原因。')

heading('四 项目计划')
add_text('第1周：阅读课程论文与协议标准，确定系统版本、实验拓扑和评价指标。第2周：搭建环境，完成三类系统的IPID采样与机制对比。第3周：完成Idle scan与TCP连接存在性检测实验。第4—5周：完成TCP连接劫持实验，加入背景流量等干扰条件，并开展防御对照。第6周：整理数据、交叉复核结果，完成报告与演示。实验以可控的历史受影响Linux版本为复现重点，其他系统用于机制比较；未复现的情形保留证据并分析原因。')

heading('五 预期分工')
table = doc.add_table(rows=1, cols=2)
table.alignment = WD_TABLE_ALIGNMENT.CENTER
table.autofit = False
table.columns[0].width = Cm(1.7)
table.columns[1].width = Cm(15.9)
table.cell(0,0).text = '成员'
table.cell(0,1).text = '主要职责'
members = [
    ('成员A', '统筹进度，负责Linux实现分析、环境搭建与公共测试脚本'),
    ('成员B', '负责Windows机制调研、Idle scan实验及结果分析'),
    ('成员C', '负责macOS机制调研、TCP连接存在性检测及统计分析'),
    ('成员D', '负责TCP连接劫持实验、防御方案设计与对照评估'),
]
for name, duty in members:
    cells = table.add_row().cells
    cells[0].text = name
    cells[1].text = duty

pr = table._tbl.tblPr
borders = OxmlElement('w:tblBorders')
for side in ['top','left','bottom','right','insideH','insideV']:
    border = OxmlElement('w:'+side)
    border.set(qn('w:val'),'single'); border.set(qn('w:sz'),'4'); border.set(qn('w:color'),'D9D9D9')
    borders.append(border)
pr.append(borders)
for i, row in enumerate(table.rows):
    cant = OxmlElement('w:cantSplit'); row._tr.get_or_add_trPr().append(cant)
    for j, cell in enumerate(row.cells):
        cell.width = Cm(1.7 if j == 0 else 15.9)
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        tcPr = cell._tc.get_or_add_tcPr()
        margins = OxmlElement('w:tcMar')
        for edge, val in [('top','30'),('bottom','30'),('left','85'),('right','85')]:
            el = OxmlElement('w:'+edge); el.set(qn('w:w'),val); el.set(qn('w:type'),'dxa'); margins.append(el)
        tcPr.append(margins)
        if i == 0:
            shd = OxmlElement('w:shd'); shd.set(qn('w:fill'),'F0F0F0'); tcPr.append(shd)
        p = cell.paragraphs[0]
        p.paragraph_format.line_spacing = Pt(13)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER if j == 0 else WD_ALIGN_PARAGRAPH.LEFT
        for r in p.runs:
            r.font.size = Pt(10)
            r.bold = i == 0
table.rows[0]._tr.get_or_add_trPr().append(OxmlElement('w:tblHeader'))
p = add_text('各成员撰写对应章节，实验由另一名成员交叉复核，全组共同完成报告整合与答辩。')
p.paragraph_format.space_before = Pt(3)

heading('六 预期成果')
add_text('提交一份完整实验报告、一套可复现的实验脚本与环境说明、跨系统机制对照表、抓包与统计图表，以及防御建议和演示材料，形成对IPID侧信道“何时泄露、能够推断什么、如何降低风险”的系统认识。')

doc.core_properties.title = '网络协议中IPID侧信道漏洞的威胁分析 项目立项书'
doc.core_properties.subject = '四人课程项目立项书'
doc.core_properties.author = ''
doc.core_properties.last_modified_by = ''
for root in [doc.styles.element, doc._element]:
    for border in list(root.iter(qn('w:pBdr'))):
        border.getparent().remove(border)
doc.save(OUT)
print(OUT)
