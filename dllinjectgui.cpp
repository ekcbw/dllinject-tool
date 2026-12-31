#include "dllinject.h"
#include "dllinjectgui.h"
#include "./ui_dllinjectgui.h"
#include <algorithm>
#include <string>
#include <QMessageBox>
#include <QFile>
#include <QFileDialog>
#include <QDir>
#include <QListWidgetItem>
#include <QKeyEvent>
#include <QDebug>
#include <QTimer>
#include <QFileInfo>
#include <QStringList>
#ifdef Q_OS_WIN
#include <windows.h>
#include <tlhelp32.h>
#endif

#ifdef Q_OS_WIN
static const char *const kInjectionTitle = "DLL Injection";
static const char *const kSelectionHint = "Please select a DLL first!";
#else
static const char *const kInjectionTitle = "Library Injection";
static const char *const kSelectionHint = "Please select a shared object first!";
#endif

// Helper: 获取所有进程名和PID
QList<QPair<QString, quint32>> getAllProcesses() {
    QList<QPair<QString, quint32>> result;
#ifdef Q_OS_WIN
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return result;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (Process32First(hSnap, &pe)) {
        do {
            result.append(qMakePair(QString::fromWCharArray(pe.szExeFile),
                                    static_cast<quint32>(pe.th32ProcessID)));
        } while (Process32Next(hSnap, &pe));
    }
    CloseHandle(hSnap);
#elif defined(Q_OS_LINUX)
    const QStringList entries = QDir("/proc").entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &entry : entries) {
        bool isPid = false;
        const quint32 pid = entry.toUInt(&isPid);
        if (!isPid) continue;

        // 跳过没有命令行的内核线程
        QFile cmdline(QString("/proc/%1/cmdline").arg(pid));
        if (cmdline.open(QIODevice::ReadOnly) && cmdline.readAll().isEmpty()) continue;

        // comm 最多 15 个字符，取不到时退回可执行文件名
        QString name;
        QFile comm(QString("/proc/%1/comm").arg(pid));
        if (comm.open(QIODevice::ReadOnly)) {
            name = QString::fromLocal8Bit(comm.readLine()).trimmed();
        }
        if (name.isEmpty()) {
            name = QFileInfo(QString("/proc/%1/exe").arg(pid)).fileName();
        }
        if (name.isEmpty()) name = QStringLiteral("?");

        result.append(qMakePair(name, pid));
    }
    std::sort(result.begin(), result.end(),
              [](const QPair<QString, quint32> &left, const QPair<QString, quint32> &right) {
                  return left.second < right.second;
              });
#endif
    return result;
}

DLLInjectGUI::DLLInjectGUI(QWidget *parent)
    : QMainWindow(parent),DLL_path(),
    ui(new Ui::DLLInjectGUI) {
    ui->setupUi((QMainWindow *)this);

#if !defined(Q_OS_WIN)
    setWindowTitle(tr("Library Hook Tool"));
    ui->btnSelect->setText(tr("Select Library"));
    ui->btnInject->setText(tr("Inject Library"));
#endif

    // 初始化进程列表
    refreshProcessList();

    // 搜索框回车
    connect(ui->txtSearch, &QLineEdit::returnPressed, this, &DLLInjectGUI::onSearch);
    // 搜索、刷新按钮
    connect(ui->btnSearch, &QPushButton::clicked, this, &DLLInjectGUI::onSearch);
    connect(ui->btnRefresh, &QPushButton::clicked, this, [this](){refreshProcessList();});

    // 列表选中变化
    connect(ui->lstProcess, &QListWidget::itemSelectionChanged, this, &DLLInjectGUI::onSelectionChanged);

    // 选择DLL按钮
    connect(ui->btnSelect, &QPushButton::clicked, this, &DLLInjectGUI::onSelectDLL);
    // 注入按钮
    connect(ui->btnInject, &QPushButton::clicked, this, &DLLInjectGUI::onInject);

    ui->btnInject->setEnabled(false);
    for(int tm=180;tm<1500;tm+=100){ // TODO: 解决缩放后窗口边缘不显示
        QTimer::singleShot(tm, this, &DLLInjectGUI::updateLayoutSize);
    }
}

DLLInjectGUI::~DLLInjectGUI() {
    delete ui;
}

void DLLInjectGUI::refreshProcessList(const QString &filter) {
    ui->lstProcess->clear();
    processList = getAllProcesses();
    for (const auto &pair : processList) {
        QString itemText = QString("%1 (%2)").arg(pair.first).arg(pair.second);
        if (filter.isEmpty() || itemText.contains(filter, Qt::CaseInsensitive)) {
            QListWidgetItem *item = new QListWidgetItem(itemText, ui->lstProcess);
            item->setData(Qt::UserRole, QVariant::fromValue(static_cast<qulonglong>(pair.second)));
        }
    }
}

void DLLInjectGUI::onSearch() {
    QString filter = ui->txtSearch->text();
    refreshProcessList(filter);
}

void DLLInjectGUI::onSelectionChanged() {
    ui->btnInject->setEnabled(!ui->lstProcess->selectedItems().isEmpty());
}

void DLLInjectGUI::onSelectDLL() {
    // 调用系统文件选择对话框
    QString dllPath = QFileDialog::getOpenFileName(
        this,                             // 父窗口
        QString(),                        // 对话框标题
        QString(),                        // 初始目录
#if defined(Q_OS_WIN)
        tr("DLL (*.dll);;All Files (*)")  // 文件过滤器
#else
        tr("Shared Object (*.so);;All Files (*)")  // 文件过滤器
#endif
    );

    // 如果选择了文件
    if (!dllPath.isEmpty()) {
        // 将路径转换为标准格式（替换反斜杠为正斜杠）
        dllPath = QDir::toNativeSeparators(dllPath);

        // 将路径保存到成员变量中
        DLL_path = dllPath.toStdString();

        ui->lblFileName->setText(dllPath);
        QTimer::singleShot(50, this, &DLLInjectGUI::updateLayoutSize);
        QTimer::singleShot(150, this, &DLLInjectGUI::updateLayoutSize);
    }
}

void DLLInjectGUI::onInject() {
    if(DLL_path.empty()){
        QMessageBox::warning(this, kInjectionTitle, kSelectionHint);
        return;
    }
    QList<QListWidgetItem*> selected = ui->lstProcess->selectedItems();
    int success = 0, fail = 0;
    std::string msgs;
    for (auto *item : selected) {
        quint32 pid = item->data(Qt::UserRole).toUInt();
        if (injectDLL(pid, DLL_path.c_str())){
            success++;
        } else {
            fail++;
            if(lastErrMsg){
                msgs+=lastErrMsg;
                msgs+='\n';
            }
        }
    }
    if(!msgs.empty()) msgs = "Errors:\n" + msgs;
    QMessageBox::information(this, kInjectionTitle,
                             QString("Injection finished.\nSuccess: %1\nFailed: %2\n%3")\
                                 .arg(success).arg(fail).arg(msgs.c_str()));
}

void DLLInjectGUI::updateLayoutSize(){
    QLayout *layout = ui->verticalLayout;
    if (layout) {
        QRect curGeometry = layout->geometry();

        QRect newGeometry(
            curGeometry.x(),
            curGeometry.y(),
            this->size().width() - 6,
            this->size().height() - 6
        );

        layout->setGeometry(newGeometry);
    }
}
void DLLInjectGUI::resizeEvent(QResizeEvent *event){
    QMainWindow::resizeEvent(event);
    updateLayoutSize();
}
void DLLInjectGUI::keyPressEvent(QKeyEvent *event) {
    if (event->key() == Qt::Key_Control) {
        ui->lstProcess->setSelectionMode(QAbstractItemView::MultiSelection);
    } else if (event->key() == Qt::Key_Shift) {
        ui->lstProcess->setSelectionMode(QAbstractItemView::ExtendedSelection);
    }
    // 传递给基类处理其它按键事件
    QMainWindow::keyPressEvent(event);
}

void DLLInjectGUI::keyReleaseEvent(QKeyEvent *event) {
    if (event->key() == Qt::Key_Control || event->key() == Qt::Key_Shift) {
        ui->lstProcess->setSelectionMode(QAbstractItemView::SingleSelection);
    }
    QMainWindow::keyReleaseEvent(event);
}
