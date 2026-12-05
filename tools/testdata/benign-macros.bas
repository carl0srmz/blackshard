' Benign business macros, as offices write them: report formatting, a monthly summary saved
' as PDF, refreshing data when a workbook opens, importing a folder of workbooks, opening a
' folder in Explorer, mailing a report through Outlook, a log file, Word's Document_Open and
' mail merge, CSV export, data cleaning, invoice numbers kept with SaveSetting, exchange rates
' over XMLHTTP, Windows API calls, print setup, an Access query, change tracking, templates and
' a web query. Each module follows a line "'=== <key>". archive.rs packages them as macro
' documents and checks that nothing flags them; they are also a clean corpus of their own.
'=== FormatReport
Attribute VB_Name = "FormatReport"
Option Explicit

' Formats the report sheet: headers, number formats, borders and column widths.
Public Sub FormatReport()
    Dim ws As Worksheet
    Dim lastRow As Long, lastCol As Long
    Set ws = ThisWorkbook.Worksheets("Report")
    lastRow = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    lastCol = ws.Cells(1, ws.Columns.Count).End(xlToLeft).Column

    With ws.Range(ws.Cells(1, 1), ws.Cells(1, lastCol))
        .Font.Bold = True
        .Interior.Color = RGB(31, 78, 121)
        .Font.Color = RGB(255, 255, 255)
        .HorizontalAlignment = xlCenter
    End With

    ws.Range(ws.Cells(2, 3), ws.Cells(lastRow, 3)).NumberFormat = "dd/mm/yyyy"
    ws.Range(ws.Cells(2, 4), ws.Cells(lastRow, lastCol)).NumberFormat = "#,##0.00"

    With ws.Range(ws.Cells(1, 1), ws.Cells(lastRow, lastCol)).Borders
        .LineStyle = xlContinuous
        .Weight = xlThin
        .Color = RGB(191, 191, 191)
    End With

    ws.Columns.AutoFit
    ws.Range("A2").Select
    ActiveWindow.FreezePanes = True
End Sub

Public Sub HighlightOverdue()
    Dim cell As Range
    For Each cell In ThisWorkbook.Worksheets("Report").Range("C2:C500")
        If IsDate(cell.Value) Then
            If cell.Value < Date And cell.Offset(0, 3).Value <> "Paid" Then
                cell.EntireRow.Interior.Color = RGB(255, 235, 156)
            End If
        End If
    Next cell
End Sub
'=== MonthlyReport
Attribute VB_Name = "MonthlyReport"
Option Explicit

' Builds the monthly summary from the Data sheet and saves a PDF copy beside the workbook.
Public Sub GenerateMonthlyReport()
    Dim source As Worksheet, summary As Worksheet
    Dim lastRow As Long, i As Long, outRow As Long
    Dim totals As Object
    Dim key As Variant
    Dim fileName As String

    Application.ScreenUpdating = False
    Set source = ThisWorkbook.Worksheets("Data")
    Set summary = ThisWorkbook.Worksheets("Summary")
    Set totals = CreateObject("Scripting.Dictionary")

    lastRow = source.Cells(source.Rows.Count, 1).End(xlUp).Row
    For i = 2 To lastRow
        key = source.Cells(i, 2).Value
        If Len(key) > 0 Then
            totals(key) = totals(key) + source.Cells(i, 5).Value
        End If
    Next i

    summary.Range("A2:B1000").ClearContents
    outRow = 2
    For Each key In totals.Keys
        summary.Cells(outRow, 1).Value = key
        summary.Cells(outRow, 2).Value = totals(key)
        outRow = outRow + 1
    Next key

    summary.Range("A1:B" & outRow - 1).Sort Key1:=summary.Range("B2"), Order1:=xlDescending, Header:=xlYes
    fileName = ThisWorkbook.Path & Application.PathSeparator & "Summary " & Format(Date, "yyyy-mm") & ".pdf"
    summary.ExportAsFixedFormat Type:=xlTypePDF, Filename:=fileName, Quality:=xlQualityStandard, OpenAfterPublish:=False
    Application.ScreenUpdating = True
    MsgBox "The summary was saved as " & fileName, vbInformation, "Monthly report"
End Sub

Public Sub AddSummaryChart()
    Dim chartObject As ChartObject
    With ThisWorkbook.Worksheets("Summary")
        For Each chartObject In .ChartObjects
            chartObject.Delete
        Next chartObject
        Set chartObject = .ChartObjects.Add(Left:=250, Top:=20, Width:=420, Height:=260)
        chartObject.Chart.SetSourceData Source:=.Range("A1:B13")
        chartObject.Chart.ChartType = xlColumnClustered
        chartObject.Chart.HasTitle = True
        chartObject.Chart.ChartTitle.Text = "Sales by region"
    End With
End Sub
'=== RefreshOnOpen
Attribute VB_Name = "ThisWorkbook"
Attribute VB_Base = "0{00020819-0000-0000-C000-000000000046}"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = True
Attribute VB_TemplateDerived = False
Attribute VB_Customizable = True
Option Explicit

' Refreshes the sales queries and pivot tables whenever the workbook is opened.
Private Sub Workbook_Open()
    Dim connection As WorkbookConnection
    Dim ws As Worksheet
    Dim pivot As PivotTable

    On Error GoTo Failed
    Application.StatusBar = "Refreshing data..."
    For Each connection In ThisWorkbook.Connections
        connection.Refresh
    Next connection
    For Each ws In ThisWorkbook.Worksheets
        For Each pivot In ws.PivotTables
            pivot.RefreshTable
        Next pivot
    Next ws
    ThisWorkbook.Worksheets("Dashboard").Range("B1").Value = "Last refreshed " & Format(Now, "dd mmm yyyy hh:nn")
    Application.StatusBar = False
    Exit Sub
Failed:
    Application.StatusBar = False
    MsgBox "The data could not be refreshed: " & Err.Description, vbExclamation
End Sub

Private Sub Workbook_BeforeClose(Cancel As Boolean)
    Application.StatusBar = False
End Sub
'=== ImportFiles
Attribute VB_Name = "ImportFiles"
Option Explicit

' Asks for a folder and copies the first sheet of every workbook in it into this one.
Public Sub ImportFolder()
    Dim picker As FileDialog
    Dim folder As String, file As String
    Dim source As Workbook
    Dim target As Worksheet
    Dim nextRow As Long

    Set picker = Application.FileDialog(msoFileDialogFolderPicker)
    picker.Title = "Choose the folder with the branch reports"
    If picker.Show <> -1 Then Exit Sub
    folder = picker.SelectedItems(1)
    If Right(folder, 1) <> "\" Then folder = folder & "\"

    Set target = ThisWorkbook.Worksheets("Combined")
    Application.ScreenUpdating = False
    file = Dir(folder & "*.xls*")
    Do While Len(file) > 0
        Set source = Workbooks.Open(folder & file, ReadOnly:=True)
        nextRow = target.Cells(target.Rows.Count, 1).End(xlUp).Row + 1
        source.Worksheets(1).UsedRange.Offset(1, 0).Copy target.Cells(nextRow, 1)
        source.Close SaveChanges:=False
        file = Dir()
    Loop
    Application.ScreenUpdating = True
End Sub

Public Function PickFile() As String
    Dim chosen As Variant
    chosen = Application.GetOpenFilename("Excel files (*.xlsx;*.xlsm),*.xlsx;*.xlsm", , "Select a workbook")
    If chosen <> False Then PickFile = chosen
End Function
'=== OpenFolder
Attribute VB_Name = "OpenFolder"
Option Explicit

' Opens the folder this workbook is saved in, or the shared reports folder, in Explorer.
Public Sub OpenWorkbookFolder()
    If Len(ThisWorkbook.Path) = 0 Then
        MsgBox "Save the workbook first.", vbInformation
        Exit Sub
    End If
    Shell "explorer.exe """ & ThisWorkbook.Path & """", vbNormalFocus
End Sub

Public Sub OpenReportsFolder()
    Dim folder As String
    folder = Environ("USERPROFILE") & "\Documents\Reports"
    If Dir(folder, vbDirectory) = "" Then MkDir folder
    Shell "explorer.exe """ & folder & """", vbNormalFocus
End Sub
'=== SendReport
Attribute VB_Name = "SendReport"
Option Explicit

' Saves a copy of the report and opens a new Outlook message with it attached, for review.
Public Sub EmailReport()
    Dim outlookApp As Object, mail As Object
    Dim copyPath As String

    copyPath = Environ("TEMP") & "\Weekly report " & Format(Date, "yyyy-mm-dd") & ".xlsx"
    Application.DisplayAlerts = False
    ThisWorkbook.Worksheets("Report").Copy
    ActiveWorkbook.SaveAs Filename:=copyPath, FileFormat:=xlOpenXMLWorkbook
    ActiveWorkbook.Close SaveChanges:=False
    Application.DisplayAlerts = True

    Set outlookApp = CreateObject("Outlook.Application")
    Set mail = outlookApp.CreateItem(0)
    With mail
        .To = ThisWorkbook.Worksheets("Settings").Range("B2").Value
        .CC = ThisWorkbook.Worksheets("Settings").Range("B3").Value
        .Subject = "Weekly report " & Format(Date, "d mmmm yyyy")
        .Body = "Hello," & vbCrLf & vbCrLf & "Please find this week's report attached." & vbCrLf & vbCrLf & "Regards," & vbCrLf & Application.UserName
        .Attachments.Add copyPath
        .Display
    End With
    Kill copyPath
End Sub
'=== LogWriter
Attribute VB_Name = "LogWriter"
Option Explicit

' Appends a line to a log file in the workbook's folder, and keeps a dated archive folder.
Public Sub WriteLog(ByVal message As String)
    Dim fso As Object, stream As Object
    Dim logPath As String
    Set fso = CreateObject("Scripting.FileSystemObject")
    logPath = ThisWorkbook.Path & "\changes.log"
    Set stream = fso.OpenTextFile(logPath, 8, True)
    stream.WriteLine Format(Now, "yyyy-mm-dd hh:nn:ss") & vbTab & Environ("USERNAME") & vbTab & message
    stream.Close
End Sub

Public Sub ArchiveWorkbook()
    Dim fso As Object
    Dim archiveFolder As String
    Set fso = CreateObject("Scripting.FileSystemObject")
    archiveFolder = ThisWorkbook.Path & "\Archive\" & Format(Date, "yyyy")
    If Not fso.FolderExists(ThisWorkbook.Path & "\Archive") Then fso.CreateFolder ThisWorkbook.Path & "\Archive"
    If Not fso.FolderExists(archiveFolder) Then fso.CreateFolder archiveFolder
    ThisWorkbook.SaveCopyAs archiveFolder & "\" & Format(Now, "yyyymmdd_hhnn") & " " & ThisWorkbook.Name
    WriteLog "Archived a copy to " & archiveFolder
End Sub
'=== WordAutoOpen
Attribute VB_Name = "ThisDocument"
Attribute VB_Base = "1Normal.ThisDocument"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = True
Attribute VB_TemplateDerived = True
Attribute VB_Customizable = True
Option Explicit

' Updates the fields and the table of contents when the document is opened.
Private Sub Document_Open()
    Dim toc As TableOfContents
    Application.ScreenUpdating = False
    ActiveDocument.Fields.Update
    For Each toc In ActiveDocument.TablesOfContents
        toc.Update
    Next toc
    ActiveWindow.View.Type = wdPrintView
    ActiveWindow.ActivePane.View.Zoom.PageFit = wdPageFitBestFit
    Application.ScreenUpdating = True
End Sub

Private Sub Document_Close()
    If ActiveDocument.Saved = False Then
        ActiveDocument.Fields.Update
    End If
End Sub
'=== MailMerge
Attribute VB_Name = "MailMerge"
Option Explicit

' Merges the customer letter with the address list kept beside the document.
Public Sub RunMailMerge()
    Dim dataSource As String
    dataSource = ActiveDocument.Path & "\Customers.xlsx"
    If Dir(dataSource) = "" Then
        MsgBox "The address list was not found: " & dataSource, vbExclamation, "Mail merge"
        Exit Sub
    End If
    With ActiveDocument.MailMerge
        .MainDocumentType = wdFormLetters
        .OpenDataSource Name:=dataSource, ConfirmConversions:=False, ReadOnly:=True, _
            Connection:="Provider=Microsoft.ACE.OLEDB.12.0;Data Source=" & dataSource & ";", _
            SQLStatement:="SELECT * FROM `Customers$` WHERE `Active` = TRUE"
        .Destination = wdSendToNewDocument
        .SuppressBlankLines = True
        .DataSource.FirstRecord = wdDefaultFirstRecord
        .DataSource.LastRecord = wdDefaultLastRecord
        .Execute Pause:=False
    End With
End Sub

Public Sub FillLetter()
    Dim customer As String
    customer = InputBox("Customer name:", "New letter")
    If Len(customer) = 0 Then Exit Sub
    With ActiveDocument
        If .Bookmarks.Exists("Customer") Then .Bookmarks("Customer").Range.Text = customer
        If .Bookmarks.Exists("LetterDate") Then .Bookmarks("LetterDate").Range.Text = Format(Date, "d mmmm yyyy")
        If .Bookmarks.Exists("Author") Then .Bookmarks("Author").Range.Text = Application.UserName
    End With
End Sub
'=== ExportCsv
Attribute VB_Name = "ExportCsv"
Option Explicit

' Exports every visible sheet as a CSV file into a folder named after the workbook.
Public Sub ExportSheets()
    Dim ws As Worksheet
    Dim folder As String
    folder = ThisWorkbook.Path & "\" & Replace(ThisWorkbook.Name, ".xlsm", "") & " CSV"
    If Dir(folder, vbDirectory) = "" Then MkDir folder
    Application.DisplayAlerts = False
    For Each ws In ThisWorkbook.Worksheets
        If ws.Visible = xlSheetVisible Then
            ws.Copy
            ActiveWorkbook.SaveAs Filename:=folder & "\" & ws.Name & ".csv", FileFormat:=xlCSVUTF8
            ActiveWorkbook.Close SaveChanges:=False
        End If
    Next ws
    Application.DisplayAlerts = True
    MsgBox ThisWorkbook.Worksheets.Count & " sheets exported to " & folder, vbInformation
End Sub
'=== CleanData
Attribute VB_Name = "CleanData"
Option Explicit

' Trims spaces, fixes text-stored numbers and removes duplicate customer rows.
Public Sub CleanCustomerList()
    Dim ws As Worksheet
    Dim cell As Range
    Dim lastRow As Long
    Set ws = ThisWorkbook.Worksheets("Customers")
    lastRow = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    For Each cell In ws.Range("A2:F" & lastRow)
        If Not IsEmpty(cell.Value) And VarType(cell.Value) = vbString Then
            cell.Value = Application.WorksheetFunction.Trim(cell.Value)
            If IsNumeric(cell.Value) And cell.Column >= 5 Then cell.Value = CDbl(cell.Value)
        End If
    Next cell
    ws.Range("A1:F" & lastRow).RemoveDuplicates Columns:=Array(1, 2), Header:=xlYes
    ws.Range("A1:F" & lastRow).AutoFilter Field:=6, Criteria1:="<>"
End Sub

Public Function ProperCaseName(ByVal value As String) As String
    ProperCaseName = StrConv(LCase(Trim(value)), vbProperCase)
End Function
'=== InvoiceNumber
Attribute VB_Name = "InvoiceNumber"
Option Explicit

' Gives each new invoice the next number, remembered in the user's VBA settings.
Public Sub NextInvoice()
    Dim number As Long
    number = CLng(GetSetting("InvoiceTemplate", "Numbers", "Last", "1000")) + 1
    SaveSetting "InvoiceTemplate", "Numbers", "Last", CStr(number)
    With ThisWorkbook.Worksheets("Invoice")
        .Range("F3").Value = "INV-" & Format(number, "000000")
        .Range("F4").Value = Date
        .Range("B12:F40").ClearContents
    End With
End Sub

Public Sub SaveInvoicePdf()
    Dim target As String
    With ThisWorkbook.Worksheets("Invoice")
        target = ThisWorkbook.Path & "\Invoices\" & .Range("F3").Value & ".pdf"
        If Dir(ThisWorkbook.Path & "\Invoices", vbDirectory) = "" Then MkDir ThisWorkbook.Path & "\Invoices"
        .ExportAsFixedFormat Type:=xlTypePDF, Filename:=target, OpenAfterPublish:=True
    End With
End Sub
'=== ExchangeRates
Attribute VB_Name = "ExchangeRates"
Option Explicit

' Fetches today's reference rates from the finance intranet and writes them into the Rates sheet.
Public Sub UpdateRates()
    Dim request As Object
    Dim lines() As String, parts() As String
    Dim i As Long, outRow As Long

    Set request = CreateObject("MSXML2.XMLHTTP.6.0")
    request.Open "GET", "https://finance.intranet.example.com/rates/today.csv", False
    request.setRequestHeader "Accept", "text/csv"
    request.send
    If request.Status <> 200 Then
        MsgBox "The rates service answered " & request.Status & ".", vbExclamation
        Exit Sub
    End If

    lines = Split(request.responseText, vbLf)
    outRow = 2
    With ThisWorkbook.Worksheets("Rates")
        .Range("A2:C200").ClearContents
        For i = 1 To UBound(lines)
            parts = Split(lines(i), ",")
            If UBound(parts) >= 1 Then
                .Cells(outRow, 1).Value = parts(0)
                .Cells(outRow, 2).Value = Val(parts(1))
                .Cells(outRow, 3).Value = Date
                outRow = outRow + 1
            End If
        Next i
    End With
End Sub
'=== WindowsUser
Attribute VB_Name = "WindowsUser"
Option Explicit

#If VBA7 Then
    Private Declare PtrSafe Function GetUserName Lib "advapi32.dll" Alias "GetUserNameA" (ByVal lpBuffer As String, nSize As Long) As Long
    Private Declare PtrSafe Sub Sleep Lib "kernel32" (ByVal dwMilliseconds As Long)
#Else
    Private Declare Function GetUserName Lib "advapi32.dll" Alias "GetUserNameA" (ByVal lpBuffer As String, nSize As Long) As Long
    Private Declare Sub Sleep Lib "kernel32" (ByVal dwMilliseconds As Long)
#End If

' Stamps the approver's Windows user name and the time on the approval sheet.
Public Sub Approve()
    Dim buffer As String
    Dim size As Long
    buffer = String(256, vbNullChar)
    size = 255
    If GetUserName(buffer, size) <> 0 Then
        buffer = Left(buffer, size - 1)
    Else
        buffer = Environ("USERNAME")
    End If
    With ThisWorkbook.Worksheets("Approval")
        .Range("C4").Value = buffer
        .Range("C5").Value = Now
        .Range("C6").Value = "Approved"
    End With
    Sleep 200
    ThisWorkbook.Save
End Sub
'=== PrintSetup
Attribute VB_Name = "PrintSetup"
Option Explicit

' Sets up every sheet to print on A4 landscape, one page wide, and prints the selected ones.
Public Sub PreparePrinting()
    Dim ws As Worksheet
    Application.PrintCommunication = False
    For Each ws In ThisWorkbook.Worksheets
        With ws.PageSetup
            .Orientation = xlLandscape
            .PaperSize = xlPaperA4
            .Zoom = False
            .FitToPagesWide = 1
            .FitToPagesTall = False
            .CenterFooter = "Page &P of &N"
            .LeftFooter = "&F"
            .RightFooter = "Printed &D"
            .PrintTitleRows = "$1:$1"
        End With
    Next ws
    Application.PrintCommunication = True
End Sub

Public Sub PrintSelectedSheets()
    If MsgBox("Print the selected sheets?", vbYesNo + vbQuestion) = vbYes Then
        ActiveWindow.SelectedSheets.PrintOut Copies:=1, Collate:=True
    End If
End Sub
'=== DatabaseQuery
Attribute VB_Name = "DatabaseQuery"
Option Explicit

' Reads open orders from the shared Access database into the Orders sheet.
Public Sub LoadOpenOrders()
    Dim connection As Object, records As Object
    Dim databasePath As String
    databasePath = ThisWorkbook.Worksheets("Settings").Range("B5").Value
    Set connection = CreateObject("ADODB.Connection")
    connection.Open "Provider=Microsoft.ACE.OLEDB.12.0;Data Source=" & databasePath & ";Persist Security Info=False;"
    Set records = CreateObject("ADODB.Recordset")
    records.Open "SELECT OrderID, Customer, OrderDate, Amount FROM Orders WHERE Status = 'Open' ORDER BY OrderDate", connection, 0, 1
    With ThisWorkbook.Worksheets("Orders")
        .Range("A2:D5000").ClearContents
        .Range("A2").CopyFromRecordset records
    End With
    records.Close
    connection.Close
End Sub
'=== ChangeTracking
Attribute VB_Name = "Sheet1"
Attribute VB_Base = "0{00020820-0000-0000-C000-000000000046}"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = True
Attribute VB_TemplateDerived = False
Attribute VB_Customizable = True
Option Explicit

' Stamps who changed a row of the tracker, and when.
Private Sub Worksheet_Change(ByVal Target As Range)
    Dim cell As Range
    If Intersect(Target, Me.Range("A2:F1000")) Is Nothing Then Exit Sub
    Application.EnableEvents = False
    For Each cell In Intersect(Target, Me.Range("A2:F1000")).Rows
        Me.Cells(cell.Row, 7).Value = Now
        Me.Cells(cell.Row, 8).Value = Application.UserName
    Next cell
    Application.EnableEvents = True
End Sub
'=== WordTemplate
Attribute VB_Name = "NewFromTemplate"
Option Explicit

' Creates a quote from the company template and fills in its fields from a short dialog.
Public Sub NewQuote()
    Dim templatePath As String
    Dim quote As Document
    Dim customer As String, amount As String
    templatePath = Options.DefaultFilePath(wdWorkgroupTemplatesPath) & "\Quote.dotx"
    If Dir(templatePath) = "" Then templatePath = ActiveDocument.AttachedTemplate.FullName
    customer = InputBox("Customer:", "New quote")
    If Len(customer) = 0 Then Exit Sub
    amount = InputBox("Amount (EUR):", "New quote", "0.00")
    Set quote = Documents.Add(Template:=templatePath)
    With quote
        .Bookmarks("Customer").Range.Text = customer
        .Bookmarks("Amount").Range.Text = Format(CDbl(amount), "#,##0.00")
        .Bookmarks("ValidUntil").Range.Text = Format(DateAdd("d", 30, Date), "d mmmm yyyy")
        .Fields.Update
    End With
End Sub

Public Sub ProtectForComments()
    If ActiveDocument.ProtectionType = wdNoProtection Then
        ActiveDocument.Protect Type:=wdAllowOnlyComments, NoReset:=True
    Else
        ActiveDocument.Unprotect
    End If
End Sub
'=== Utilities
Attribute VB_Name = "Utilities"
Option Explicit

Public Function WorkingDaysBetween(ByVal startDate As Date, ByVal endDate As Date) As Long
    WorkingDaysBetween = Application.WorksheetFunction.NetworkDays(startDate, endDate)
End Function

Public Function LastRow(ByVal ws As Worksheet, Optional ByVal column As Long = 1) As Long
    LastRow = ws.Cells(ws.Rows.Count, column).End(xlUp).Row
End Function

Public Function SheetExists(ByVal name As String) As Boolean
    Dim ws As Worksheet
    On Error Resume Next
    Set ws = ThisWorkbook.Worksheets(name)
    SheetExists = Not ws Is Nothing
    On Error GoTo 0
End Function

Public Sub ShowProgress(ByVal done As Long, ByVal total As Long)
    Application.StatusBar = "Processing " & done & " of " & total & " (" & Format(done / total, "0%") & ")"
    DoEvents
End Sub
'=== BackupOnSave
Attribute VB_Name = "ThisWorkbook"
Attribute VB_Base = "0{00020819-0000-0000-C000-000000000046}"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = True
Attribute VB_TemplateDerived = False
Attribute VB_Customizable = True
Option Explicit

' Keeps a dated backup copy each time the budget is saved, and asks before closing unsaved work.
Private Sub Workbook_BeforeSave(ByVal SaveAsUI As Boolean, Cancel As Boolean)
    Dim backupFolder As String
    backupFolder = ThisWorkbook.Path & "\Backups"
    On Error Resume Next
    If Dir(backupFolder, vbDirectory) = "" Then MkDir backupFolder
    ThisWorkbook.SaveCopyAs backupFolder & "\" & Format(Now, "yyyy-mm-dd hhnn") & " " & ThisWorkbook.Name
    On Error GoTo 0
End Sub

Private Sub Workbook_Open()
    ThisWorkbook.Worksheets("Budget").Activate
    ThisWorkbook.Worksheets("Budget").Range("A1").Select
    Application.Calculation = xlCalculationAutomatic
End Sub
'=== WebQuery
Attribute VB_Name = "WebQuery"
Option Explicit

' Imports the published price list from the supplier's web page into the Prices sheet.
Public Sub ImportPriceList()
    Dim ws As Worksheet
    Dim query As QueryTable
    Set ws = ThisWorkbook.Worksheets("Prices")
    For Each query In ws.QueryTables
        query.Delete
    Next query
    ws.Cells.Clear
    Set query = ws.QueryTables.Add(Connection:="URL;https://www.example.com/pricelist.html", Destination:=ws.Range("A1"))
    With query
        .WebSelectionType = xlSpecifiedTables
        .WebTables = "1"
        .WebFormatting = xlWebFormattingNone
        .RefreshStyle = xlOverwriteCells
        .Refresh BackgroundQuery:=False
    End With
End Sub
