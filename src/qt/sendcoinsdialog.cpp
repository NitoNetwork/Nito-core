// Copyright (c) 2011-2022 The Bitcoin Core developers
// Copyright (c) 2024 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/nito-config.h>
#endif

#include <qt/sendcoinsdialog.h>
#include <qt/forms/ui_sendcoinsdialog.h>

#include <qt/addresstablemodel.h>
#include <qt/nitounits.h>
#include <qt/clientmodel.h>
#include <qt/coincontroldialog.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/psbtoperationsdialog.h>
#include <qt/sendcoinsentry.h>

#include <chainparams.h>
#include <consensus/private_tx_verify.h>
#include <interfaces/node.h>
#include <node/interface_ui.h>
#include <policy/fees.h>
#include <private/private_address.h>
#include <txmempool.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <memory>

#include <QCoreApplication>
#include <QFontMetrics>
#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLayout>
#include <QPalette>
#include <QProgressDialog>
#include <QPushButton>
#include <QScrollBar>
#include <QSettings>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QTextDocument>
#include <QtGlobal>

using wallet::CCoinControl;
using wallet::DEFAULT_PAY_TX_FEE;

// This is a display threshold. Payment selection and the 50-action limit
// remain independent of the number of notes in the wallet.
static constexpr size_t MIN_NOTES_FOR_CONSOLIDATION_BUTTON{11};

struct SendCoinsDialog::Consolidation {
    std::vector<interfaces::PrivateConsolidationBatch> batches;
    CCoinControl control;
    bool needs_another_round;
    bool for_payment;
    size_t submitted{0};
};

static constexpr std::array confTargets{2, 4, 6, 12, 24, 48, 144, 504, 1008};
int getConfTargetForIndex(int index) {
    if (index+1 > static_cast<int>(confTargets.size())) {
        return confTargets.back();
    }
    if (index < 0) {
        return confTargets[0];
    }
    return confTargets[index];
}
int getIndexForConfTarget(int target) {
    for (unsigned int i = 0; i < confTargets.size(); i++) {
        if (confTargets[i] >= target) {
            return i;
        }
    }
    return confTargets.size() - 1;
}

static bool IsPrivateSendFlow(const QList<SendCoinsRecipient>& recipients, const CCoinControl& coin_control)
{
    if (coin_control.m_private_tx_source == CCoinControl::PrivateTxSource::PRIVATE_NOTES) {
        return true;
    }
    for (const SendCoinsRecipient& rcp : recipients) {
        std::array<unsigned char, NITO_ORCHARD_RAW_ADDRESS_SIZE> raw_private_address{};
        std::string private_address_error;
        if (wallet::DecodeNitoPrivateAddress(rcp.address.toStdString(), Params(), raw_private_address, private_address_error)) {
            return true;
        }
    }
    return false;
}

SendCoinsDialog::SendCoinsDialog(const PlatformStyle *_platformStyle, QWidget *parent) :
    QDialog(parent, GUIUtil::dialog_flags),
    ui(new Ui::SendCoinsDialog),
    m_coin_control(new CCoinControl),
    platformStyle(_platformStyle)
{
    ui->setupUi(this);
    ui->reviewConsolidation->hide();
    ui->privateSpendSummary->hide();
    ui->privateSpendWarning->hide();
    m_private_preview_timer.setSingleShot(true);
    m_private_preview_timer.setInterval(100);
    connect(&m_private_preview_timer, &QTimer::timeout, this, &SendCoinsDialog::updatePrivatePreview);
    connect(ui->reviewConsolidation, &QPushButton::clicked, this, &SendCoinsDialog::reviewConsolidation);
    m_prepare_timer.setInterval(25);
    connect(&m_prepare_timer, &QTimer::timeout, this, &SendCoinsDialog::pollPrivatePreparation);

    const bool dark_palette{palette().color(QPalette::Window).lightness() < 128};
    const QString panel_border{dark_palette ? QStringLiteral("rgba(96, 173, 255, 0.50)") : QStringLiteral("#9fcbf3")};
    const QString panel_background{dark_palette ? QStringLiteral("rgba(27, 117, 188, 0.16)") : QStringLiteral("#eef7ff")};
    const QString panel_style{QStringLiteral("QFrame#frameCoinControl, QFrame#frameFee { border: 1px solid %1; border-radius: 4px; background: %2; }").arg(panel_border, panel_background)};
    ui->frameCoinControl->setStyleSheet(panel_style);
    ui->frameFee->setStyleSheet(panel_style);

    if (!_platformStyle->getImagesOnButtons()) {
        ui->addButton->setIcon(QIcon());
        ui->clearButton->setIcon(QIcon());
        ui->sendButton->setIcon(QIcon());
    } else {
        ui->addButton->setIcon(_platformStyle->SingleColorIcon(":/icons/add"));
        ui->clearButton->setIcon(_platformStyle->SingleColorIcon(":/icons/remove"));
        ui->sendButton->setIcon(_platformStyle->SingleColorIcon(":/icons/send"));
    }

    addEntry();

    connect(ui->addButton, &QPushButton::clicked, this, &SendCoinsDialog::addEntry);
    connect(ui->clearButton, &QPushButton::clicked, this, &SendCoinsDialog::clear);

    // Coin Control
    connect(ui->pushButtonCoinControl, &QPushButton::clicked, this, &SendCoinsDialog::coinControlButtonClicked);

    // Coin Control: clipboard actions
    QAction *clipboardQuantityAction = new QAction(tr("Copy quantity"), this);
    QAction *clipboardAmountAction = new QAction(tr("Copy amount"), this);
    QAction *clipboardFeeAction = new QAction(tr("Copy fee"), this);
    QAction *clipboardAfterFeeAction = new QAction(tr("Copy after fee"), this);
    QAction *clipboardBytesAction = new QAction(tr("Copy bytes"), this);
    QAction *clipboardChangeAction = new QAction(tr("Copy change"), this);
    connect(clipboardQuantityAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardQuantity);
    connect(clipboardAmountAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardAmount);
    connect(clipboardFeeAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardFee);
    connect(clipboardAfterFeeAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardAfterFee);
    connect(clipboardBytesAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardBytes);
    connect(clipboardChangeAction, &QAction::triggered, this, &SendCoinsDialog::coinControlClipboardChange);
    ui->labelCoinControlQuantity->addAction(clipboardQuantityAction);
    ui->labelCoinControlAmount->addAction(clipboardAmountAction);
    ui->labelCoinControlFee->addAction(clipboardFeeAction);
    ui->labelCoinControlAfterFee->addAction(clipboardAfterFeeAction);
    ui->labelCoinControlBytes->addAction(clipboardBytesAction);
    ui->labelCoinControlChange->addAction(clipboardChangeAction);

    // init transaction fee section
    QSettings settings;
    if (!settings.contains("fFeeSectionMinimized"))
        settings.setValue("fFeeSectionMinimized", true);
    if (!settings.contains("nFeeRadio") && settings.contains("nTransactionFee") && settings.value("nTransactionFee").toLongLong() > 0) // compatibility
        settings.setValue("nFeeRadio", 1); // custom
    if (!settings.contains("nFeeRadio"))
        settings.setValue("nFeeRadio", 0); // recommended
    if (!settings.contains("nSmartFeeSliderPosition"))
        settings.setValue("nSmartFeeSliderPosition", 0);
    if (!settings.contains("nTransactionFee"))
        settings.setValue("nTransactionFee", (qint64)DEFAULT_PAY_TX_FEE);
    ui->groupFee->setId(ui->radioSmartFee, 0);
    ui->groupFee->setId(ui->radioCustomFee, 1);
    ui->groupFee->button((int)std::max(0, std::min(1, settings.value("nFeeRadio").toInt())))->setChecked(true);
    ui->customFee->SetAllowEmpty(false);
    ui->customFee->setValue(settings.value("nTransactionFee").toLongLong());
    minimizeFeeSection(settings.value("fFeeSectionMinimized").toBool());

    GUIUtil::ExceptionSafeConnect(ui->sendButton, &QPushButton::clicked, this, &SendCoinsDialog::sendButtonClicked);
}

void SendCoinsDialog::setClientModel(ClientModel *_clientModel)
{
    this->clientModel = _clientModel;

    if (_clientModel) {
        connect(_clientModel, &ClientModel::numBlocksChanged, this, &SendCoinsDialog::updateNumberOfBlocks);
    }
}

void SendCoinsDialog::setModel(WalletModel *_model)
{
    if (model != _model && (m_private_review || m_prepare_task || m_consolidation || !fNewRecipientAllowed)) clear();
    if (model != _model) ui->reviewConsolidation->hide();
    this->model = _model;
    m_model_guard = _model;

    if(_model && _model->getOptionsModel())
    {
        for(int i = 0; i < ui->entries->count(); ++i)
        {
            SendCoinsEntry *entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
            if(entry)
            {
                entry->setModel(_model);
            }
        }

        connect(_model, &WalletModel::balanceChanged, this, &SendCoinsDialog::setBalance);
        connect(_model, &WalletModel::privateTxActivationChanged, this, [this](bool) {
            updatePrivateTxControls();
            refreshBalance();
        });
        connect(_model, &WalletModel::encryptionStatusChanged, this, [this] {
            updatePrivateTxControls();
            refreshBalance();
        });
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &SendCoinsDialog::refreshBalance);
        connect(_model->getOptionsModel(), &OptionsModel::bech32xOrchardReceiveAddressesChanged, this, [this](bool) {
            updatePrivateTxControls();
            refreshBalance();
        });
        refreshBalance();
        updatePrivateTxControls();

        // Coin Control
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
        connect(_model->getOptionsModel(), &OptionsModel::coinControlFeaturesChanged, this, &SendCoinsDialog::coinControlFeatureChanged);
        ui->frameCoinControl->setVisible(_model->getOptionsModel()->getCoinControlFeatures() || _model->privateTxUiEnabled());
        coinControlUpdateLabels();

        // fee section
        for (const int n : confTargets) {
            ui->confTargetSelector->addItem(tr("%1 (%2 blocks)").arg(GUIUtil::formatNiceTimeOffset(n*Params().GetConsensus().nPowTargetSpacing)).arg(n));
        }
        connect(ui->confTargetSelector, qOverload<int>(&QComboBox::currentIndexChanged), this, &SendCoinsDialog::updateSmartFeeLabel);
        connect(ui->confTargetSelector, qOverload<int>(&QComboBox::currentIndexChanged), this, &SendCoinsDialog::coinControlUpdateLabels);

        connect(ui->groupFee, &QButtonGroup::idClicked, this, &SendCoinsDialog::updateFeeSectionControls);
        connect(ui->groupFee, &QButtonGroup::idClicked, this, &SendCoinsDialog::coinControlUpdateLabels);

        connect(ui->customFee, &NitoAmountField::valueChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
        connect(ui->optInRBF, &QCheckBox::checkStateChanged, this, &SendCoinsDialog::updateSmartFeeLabel);
        connect(ui->optInRBF, &QCheckBox::checkStateChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
        connect(ui->checkBoxUsePrivateBalance, &QCheckBox::checkStateChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
#else
        connect(ui->optInRBF, &QCheckBox::stateChanged, this, &SendCoinsDialog::updateSmartFeeLabel);
        connect(ui->optInRBF, &QCheckBox::stateChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
        connect(ui->checkBoxUsePrivateBalance, &QCheckBox::stateChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
#endif
        connect(ui->checkBoxUsePrivateBalance, &QCheckBox::toggled, this, &SendCoinsDialog::updateCoinControlState);
        CAmount requiredFee = model->wallet().getRequiredFee(1000);
        ui->customFee->SetMinValue(requiredFee);
        if (ui->customFee->value() < requiredFee) {
            ui->customFee->setValue(requiredFee);
        }
        ui->customFee->setSingleStep(requiredFee);
        updateFeeSectionControls();
        updateSmartFeeLabel();

        // set default rbf checkbox state
        ui->optInRBF->setCheckState(Qt::Checked);

        if (model->wallet().hasExternalSigner()) {
            //: "device" usually means a hardware wallet.
            ui->sendButton->setText(tr("Sign on device"));
            if (model->getOptionsModel()->hasSigner()) {
                ui->sendButton->setEnabled(true);
                ui->sendButton->setToolTip(tr("Connect your hardware wallet first."));
            } else {
                ui->sendButton->setEnabled(false);
                //: "External signer" means using devices such as hardware wallets.
                ui->sendButton->setToolTip(tr("Set external signer script path in Options -> Wallet"));
            }
        } else if (model->wallet().privateKeysDisabled()) {
            ui->sendButton->setText(tr("Cr&eate Unsigned"));
            ui->sendButton->setToolTip(tr("Creates a Partially Signed Nito Transaction (PSBT) for use with e.g. an offline %1 wallet, or a PSBT-compatible hardware wallet.").arg(PACKAGE_NAME));
        }

        // set the smartfee-sliders default value (wallets default conf.target or last stored value)
        QSettings settings;
        if (settings.value("nSmartFeeSliderPosition").toInt() != 0) {
            // migrate nSmartFeeSliderPosition to nConfTarget
            // nConfTarget is available since 0.15 (replaced nSmartFeeSliderPosition)
            int nConfirmTarget = 25 - settings.value("nSmartFeeSliderPosition").toInt(); // 25 == old slider range
            settings.setValue("nConfTarget", nConfirmTarget);
            settings.remove("nSmartFeeSliderPosition");
        }
        if (settings.value("nConfTarget").toInt() == 0)
            ui->confTargetSelector->setCurrentIndex(getIndexForConfTarget(model->wallet().getConfirmTarget()));
        else
            ui->confTargetSelector->setCurrentIndex(getIndexForConfTarget(settings.value("nConfTarget").toInt()));
    }
}

SendCoinsDialog::~SendCoinsDialog()
{
    m_prepare_timer.stop();
    if (m_prepare_task && m_model_guard) {
        // Proof construction is not interruptible. Mark cancellation before
        // joining so its late result can never be shown or committed.
        m_model_guard->cancelAndJoinPrepareTransaction(m_prepare_task);
    }
    m_prepare_task.reset();
    m_send_unlock_context.reset();

    QSettings settings;
    settings.setValue("fFeeSectionMinimized", fFeeMinimized);
    settings.setValue("nFeeRadio", ui->groupFee->checkedId());
    settings.setValue("nConfTarget", getConfTargetForIndex(ui->confTargetSelector->currentIndex()));
    settings.setValue("nTransactionFee", (qint64)ui->customFee->value());

    delete ui;
}

bool SendCoinsDialog::PrepareSendText(QString& question_string, QString& informative_text, QString& detailed_text)
{
    QList<SendCoinsRecipient> recipients;
    bool valid = true;
    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (!entry) continue;
        if (entry->validate(model->node())) {
            recipients.append(entry->getValue());
        } else if (valid) {
            ui->scrollArea->ensureWidgetVisible(entry);
            valid = false;
        }
    }
    if (!valid || recipients.isEmpty()) return false;

    updateCoinControlState();
    CCoinControl coin_control = *m_coin_control;
    coin_control.m_allow_other_inputs = !coin_control.HasSelected();

    if (coin_control.m_private_tx_source == CCoinControl::PrivateTxSource::PRIVATE_NOTES) {
        // A keyboard shortcut can arrive before the debounced form update.
        m_private_preview_timer.stop();
        updatePrivatePreview();
        if (m_private_send_blocked) return false;
    }

    fNewRecipientAllowed = false;
    m_current_transaction = std::make_unique<WalletModelTransaction>(recipients);
    if (IsPrivateSendFlow(recipients, coin_control)) {
        const QPointer<SendCoinsDialog> guard{this};
        const auto revision = m_form_revision;
        auto unlock = model->requestUnlockContext();
        if (!guard || !m_model_guard || revision != m_form_revision) return false;
        m_send_unlock_context = std::move(unlock);
        if (!m_send_unlock_context->isValid()) {
            m_send_unlock_context.reset();
            fNewRecipientAllowed = true;
            return false;
        }
        const auto async = model->prepareTransactionAsync(*m_current_transaction, coin_control, m_send_unlock_context);
        if (!async.task) return finalizePreparedTransaction(async.status, question_string, informative_text, detailed_text);

        m_prepare_elapsed.start();
        showPreparation(async.task);
        return false;
    }

    WalletModel::UnlockContext unlock_context(model->requestUnlock());
    if (!unlock_context.isValid()) {
        fNewRecipientAllowed = true;
        return false;
    }
    return finalizePreparedTransaction(model->prepareTransaction(*m_current_transaction, coin_control), question_string, informative_text, detailed_text);
}

bool SendCoinsDialog::finalizePreparedTransaction(const WalletModel::SendCoinsReturn& prepareStatus, QString& question_string, QString& informative_text, QString& detailed_text)
{
    // process prepareStatus and on error generate message shown to user
    processSendCoinsReturn(prepareStatus,
        NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), m_current_transaction->getTransactionFee()));

    if(prepareStatus.status != WalletModel::OK) {
        m_send_unlock_context.reset();
        fNewRecipientAllowed = true;
        return false;
    }

    CAmount txFee = m_current_transaction->getTransactionFee();
    QStringList formatted;
    auto recipients = m_current_transaction->getRecipients();
    // Private recipients retain their gross amounts for replacement metadata.
    // Display the actual net amounts, including the first recipient's remainder,
    // without modifying the transaction or charging the fee twice in the total.
    if (m_current_transaction->getWtx()->HasPrivateBundle()) {
        const auto count = std::count_if(recipients.cbegin(), recipients.cend(), [](const auto& r) {
            return r.fSubtractFeeFromAmount;
        });
        if (count > 0) {
            CAmount remainder = txFee % count;
            for (auto& recipient : recipients) {
                if (!recipient.fSubtractFeeFromAmount) continue;
                recipient.amount -= txFee / count + remainder;
                remainder = 0;
            }
        }
    }
    CAmount totalAmount{txFee};
    for (const SendCoinsRecipient &rcp : recipients)
    {
        totalAmount += rcp.amount;
        // generate amount string with wallet name in case of multiwallet
        QString amount = NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), rcp.amount);
        if (model->isMultiwallet()) {
            amount = tr("%1 from wallet '%2'").arg(amount, GUIUtil::HtmlEscape(model->getWalletName()));
        }

        // generate address string
        QString address = rcp.address;

        QString recipientElement;

        {
            if(rcp.label.length() > 0) // label with address
            {
                recipientElement.append(tr("%1 to '%2'").arg(amount, GUIUtil::HtmlEscape(rcp.label)));
                recipientElement.append(QString(" (%1)").arg(address));
            }
            else // just address
            {
                recipientElement.append(tr("%1 to %2").arg(amount, address));
            }
        }
        formatted.append(recipientElement);
    }

    /*: Message displayed when attempting to create a transaction. Cautionary text to prompt the user to verify
        that the displayed transaction details represent the transaction the user intends to create. */
    question_string.append(tr("Do you want to create this transaction?"));
    question_string.append("<br /><span style='font-size:10pt;'>");
    if (model->wallet().privateKeysDisabled() && !model->wallet().hasExternalSigner()) {
        /*: Text to inform a user attempting to create a transaction of their current options. At this stage,
            a user can only create a PSBT. This string is displayed when private keys are disabled and an external
            signer is not available. */
        question_string.append(tr("Please, review your transaction proposal. This will produce a Partially Signed Nito Transaction (PSBT) which you can save or copy and then sign with e.g. an offline %1 wallet, or a PSBT-compatible hardware wallet.").arg(PACKAGE_NAME));
    } else if (model->getOptionsModel()->getEnablePSBTControls()) {
        /*: Text to inform a user attempting to create a transaction of their current options. At this stage,
            a user can send their transaction or create a PSBT. This string is displayed when both private keys
            and PSBT controls are enabled. */
        question_string.append(tr("Please, review your transaction. You can create and send this transaction or create a Partially Signed Nito Transaction (PSBT), which you can save or copy and then sign with, e.g., an offline %1 wallet, or a PSBT-compatible hardware wallet.").arg(PACKAGE_NAME));
    } else {
        /*: Text to prompt a user to review the details of the transaction they are attempting to send. */
        question_string.append(tr("Please, review your transaction."));
    }
    question_string.append("</span>%1");
    question_string.append("<hr /><b>");
    question_string.append(tr("Funding source"));
    question_string.append("</b>: ");
    question_string.append(ui->checkBoxUsePrivateBalance->isChecked() ? tr("Private balance") : tr("Transparent balance"));

    if(txFee > 0)
    {
        // append fee string if a fee is required
        question_string.append("<hr /><b>");
        question_string.append(tr("Transaction fee"));
        question_string.append("</b>");

        // append transaction size
        //: When reviewing a newly created PSBT (via Send flow), the transaction fee is shown, with "virtual size" of the transaction displayed for context
        question_string.append(" (" + tr("%1 kvB", "PSBT transaction creation").arg((double)m_current_transaction->getTransactionSize() / 1000, 0, 'g', 3) + "): ");

        // append transaction fee value
        question_string.append("<span style='color:#aa0000; font-weight:bold;'>");
        question_string.append(NitoUnits::formatHtmlWithUnit(model->getOptionsModel()->getDisplayUnit(), txFee));
        question_string.append("</span><br />");

        // append RBF message according to transaction's signalling
        question_string.append("<span style='font-size:10pt; font-weight:normal;'>");
        if (ui->optInRBF->isChecked()) {
            question_string.append(tr("You can increase the fee later (signals Replace-By-Fee, BIP-125)."));
        } else {
            question_string.append(tr("Not signalling Replace-By-Fee, BIP-125."));
        }
        question_string.append("</span>");
    }

    // add total amount in all subdivision units
    question_string.append("<hr />");
    QStringList alternativeUnits;
    for (const NitoUnit u : NitoUnits::availableUnits()) {
        if(u != model->getOptionsModel()->getDisplayUnit())
            alternativeUnits.append(NitoUnits::formatHtmlWithUnit(u, totalAmount));
    }
    question_string.append(QString("<b>%1</b>: <b>%2</b>").arg(tr("Total Amount"))
        .arg(NitoUnits::formatHtmlWithUnit(model->getOptionsModel()->getDisplayUnit(), totalAmount)));
    question_string.append(QString("<br /><span style='font-size:10pt; font-weight:normal;'>(=%1)</span>")
        .arg(alternativeUnits.join(" " + tr("or") + " ")));

    if (formatted.size() > 1) {
        question_string = question_string.arg("");
        informative_text = tr("To review recipient list click \"Show Details...\"");
        detailed_text = formatted.join("\n\n");
    } else {
        question_string = question_string.arg("<br /><br />" + formatted.at(0));
    }

    return true;
}

void SendCoinsDialog::schedulePrivatePreview()
{
    if (!m_model_guard || !model->getOptionsModel() || !model->privateTxUiEnabled() ||
        !ui->checkBoxUsePrivateBalance->isChecked()) {
        m_private_preview_timer.stop();
        ui->reviewConsolidation->hide();
        ui->privateSpendSummary->hide();
        ui->privateSpendWarning->hide();
        if (m_private_send_blocked) {
            m_private_send_blocked = false;
            if (!m_prepare_task && !m_consolidation) ui->sendButton->setEnabled(true);
        }
        return;
    }
    if (!m_prepare_task && !m_consolidation) m_private_preview_timer.start();
}

QString SendCoinsDialog::privateSpendSummary(const interfaces::PrivateSpendPlan& plan) const
{
    const auto unit = model->getOptionsModel()->getDisplayUnit();
    const QString maximum = plan.maximum > plan.fee
        ? tr("Maximum in one transaction after fees: %1").arg(NitoUnits::formatWithUnit(unit, plan.maximum - plan.fee))
        : tr("Immediate maximum unavailable");
    // A selected subset or a pending self-transfer changes what can be
    // spent now, not the total shown for the wallet.
    const CAmount total = plan.pending_confirmation || m_coin_control->HasSelectedPrivateNotes() ||
        plan.too_many_outputs || plan.selection_too_large ? model->getCachedBalance().private_total_unspent : plan.available;
    QString summary = tr("Total private balance: %1").arg(NitoUnits::formatWithUnit(unit, total));
    if (plan.note_count) summary += QStringLiteral("    ") + tr("Private notes: %1").arg(plan.note_count);
    return summary + "\n" + maximum;
}

void SendCoinsDialog::updatePrivatePreview()
{
    if (!m_model_guard || !model->getOptionsModel() || m_prepare_task || m_consolidation) return;
    updateCoinControlState();
    if (m_coin_control->m_private_tx_source != CCoinControl::PrivateTxSource::PRIVATE_NOTES) {
        schedulePrivatePreview();
        return;
    }

    const auto& control = *m_coin_control;
    QList<SendCoinsRecipient> recipients;
    CAmount amount{0};
    bool subtract{false};
    bool valid_addresses{true};
    for (int i = 0; i < ui->entries->count(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (!entry || entry->isHidden()) continue;
        const auto recipient = entry->getValue();
        valid_addresses &= model->validateAddress(recipient.address);
        subtract |= recipient.fSubtractFeeFromAmount;
        amount = MoneyRange(recipient.amount) && recipient.amount <= MAX_MONEY - amount
            ? amount + recipient.amount : MAX_MONEY;
        recipients.append(recipient);
    }
    // A blank address gives a generic send-all estimate. Never treat it as
    // evidence that a smaller payment needs a consolidation.
    const auto plan = model->planPrivateSpend(recipients, control);
    updateConsolidationButton(plan);
    ui->privateSpendSummary->setText(privateSpendSummary(plan));
    ui->privateSpendSummary->show();
    QString warning;
    if (plan.selection_too_large) {
        warning = tr("Select at most %1 confirmed private notes.").arg(MAX_PRIVATE_ORCHARD_ACTIONS);
    } else if (plan.too_many_outputs) {
        warning = tr("Reduce the number of private recipients.");
    } else if (plan.recipient_too_small) {
        warning = QCoreApplication::translate("nito-core", "The transaction amount is too small to pay the fee");
    } else if (amount > 0) {
        const CAmount net = plan.maximum - plan.fee;
        if (plan.pending_confirmation && amount > plan.available) {
            warning = tr("Wait for pending private transactions to confirm, then review the plan again.");
        } else if (amount > plan.available) {
            warning = tr("The amount exceeds your balance.");
        } else if (plan.maximum <= plan.fee) {
            warning = tr("Immediate maximum unavailable");
        } else if (!subtract && amount > plan.available - plan.fee) {
            warning = tr("The total exceeds your balance when the %1 transaction fee is included.")
                .arg(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), plan.fee));
        } else if (plan.fragmented && (valid_addresses || amount > (subtract ? plan.maximum : net))) {
            warning = tr("Consolidate notes or reduce the amount to send this payment.");
        } else if (!subtract && amount > net) {
            warning = tr("The amount exceeds your balance.");
        }
    }
    ui->privateSpendWarning->setText(warning);
    ui->privateSpendWarning->setVisible(!warning.isEmpty());
    m_private_send_blocked = !warning.isEmpty();
    ui->sendButton->setEnabled(!m_private_send_blocked);
}

bool SendCoinsDialog::allowsConsolidation() const
{
    return m_model_guard && model->getOptionsModel() && ui->checkBoxUsePrivateBalance->isChecked() &&
           model->privateTxUiEnabled() && !model->wallet().hasExternalSigner() &&
           !model->wallet().privateKeysDisabled() && !model->getOptionsModel()->getEnablePSBTControls();
}

void SendCoinsDialog::updateConsolidationButton(const interfaces::PrivateSpendPlan& payment)
{
    if (!allowsConsolidation()) {
        ui->reviewConsolidation->hide();
        return;
    }
    // Count confirmed notes across the wallet, even when coin control
    // restricts this payment to a smaller selection.
    const bool manual = m_coin_control->HasSelected() || m_coin_control->HasSelectedPrivateNotes();
    size_t confirmed = payment.note_count;
    bool pending = payment.pending_confirmation;
    if (manual || payment.too_many_outputs) {
        auto control = *m_coin_control;
        control.UnSelectAll();
        const auto all = model->planPrivateSpend({}, control);
        confirmed = all.note_count;
        pending = all.pending_confirmation;
    }
    ui->reviewConsolidation->setVisible(confirmed >= MIN_NOTES_FOR_CONSOLIDATION_BUTTON);
    ui->reviewConsolidation->setEnabled(!manual && !pending);
    ui->reviewConsolidation->setToolTip(pending ? tr("Wait for pending private transactions to confirm, then review the plan again.") : QString{});
}

void SendCoinsDialog::reviewConsolidation()
{
    if (!allowsConsolidation() || m_prepare_task || m_private_review || m_consolidation || !fNewRecipientAllowed) return;
    updateCoinControlState();
    const CCoinControl control = *m_coin_control;
    if (control.HasSelected() || control.HasSelectedPrivateNotes()) return;
    SendCoinsEntry* entry{nullptr};
    QList<SendCoinsRecipient> recipients;
    if (ui->entries->count() == 1) {
        entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(0)->widget());
        if (entry) {
            auto recipient = entry->getValue();
            recipient.amount = 0;
            recipient.fSubtractFeeFromAmount = true;
            recipients.append(recipient);
        }
    }
    const auto payment = model->planPrivateSpend(recipients, control);
    updateConsolidationButton(payment);
    if (payment.note_count < MIN_NOTES_FOR_CONSOLIDATION_BUTTON || payment.pending_confirmation) return;
    reviewPrivateSpend(payment, control, entry, 0, /*for_payment=*/false);
}

struct SendCoinsDialog::ConsolidationReview {
    CCoinControl control;
    interfaces::PrivateSpendPlan plan;
    QString summary;
    bool for_payment{false};
};

bool SendCoinsDialog::reviewPrivateSpend(const interfaces::PrivateSpendPlan& plan, const CCoinControl& control,
                                         SendCoinsEntry* entry, CAmount other_amount, bool for_payment)
{
    if (plan.selection_too_large || plan.too_many_outputs) {
        Q_EMIT message(tr("Private notes"), plan.selection_too_large
            ? tr("Select at most %1 confirmed private notes.").arg(MAX_PRIVATE_ORCHARD_ACTIONS)
            : tr("Reduce the number of private recipients."), CClientUIInterface::MSG_WARNING);
        return true;
    }
    if (for_payment && plan.note_count <= MAX_PRIVATE_ORCHARD_ACTIONS) return false;

    // Neither choice pays the recipient. The original form is preserved for a
    // separate, explicit review after any self-payments have confirmed.
    const auto unit = model->getOptionsModel()->getDisplayUnit();
    enum Choice { UseMaximum = 2, Consolidate };
    auto* box = new QDialog(this, GUIUtil::dialog_flags);
    box->setWindowTitle(tr("Private notes"));
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowModality(Qt::WindowModal);
    box->setObjectName("privateSpendReview");
    auto* layout = new QVBoxLayout(box);
    layout->setContentsMargins(18, 16, 18, 16);
    layout->setSpacing(12);
    auto label = [box, layout](const QString& text) {
        auto* line = new QLabel(text, box);
        line->setTextFormat(Qt::PlainText);
        line->setWordWrap(true);
        layout->addWidget(line);
        return line;
    };
    auto* heading = label(tr("Consolidate notes"));
    auto font = heading->font();
    font.setBold(true);
    heading->setFont(font);
    auto add_choice = [box, layout](const QString& text, const QString& name, Choice choice) {
        auto* button = new QPushButton(text, box);
        button->setObjectName(name);
        button->setAutoDefault(false);
        layout->addWidget(button);
        connect(button, &QPushButton::clicked, box, [box, choice] { box->done(choice); });
        return button;
    };
    label(privateSpendSummary(plan));
    if (entry && plan.maximum - plan.fee > other_amount) {
        add_choice(tr("Use maximum"), "usePrivateMaximum", UseMaximum);
    }

    const int width = std::clamp(39 * box->fontMetrics().horizontalAdvance(QLatin1Char('M')), 460, 620);
    std::shared_ptr<ConsolidationReview> review;
    if (allowsConsolidation() && !control.HasSelectedPrivateNotes() && !control.HasSelected() &&
        plan.note_count >= MIN_NOTES_FOR_CONSOLIDATION_BUTTON) {
        auto grouping = control;
        grouping.m_private_consolidation = true;
        auto preview = model->planPrivateSpend({}, grouping);
        label(tr("Combine confirmed notes in groups of up to %1. Keep any single note.").arg(MAX_PRIVATE_ORCHARD_ACTIONS));
        auto* details = label({});
        details->setObjectName("consolidationDetails");
        if (preview.pending_confirmation) {
            details->setText(tr("Wait for pending private transactions to confirm, then review the plan again."));
        } else if (preview.note_count != plan.note_count || preview.available != plan.available) {
            details->setText(tr("The fee or selected notes changed. Review the remaining balance before trying again."));
        } else if (preview.batches.empty()) {
            details->setText(tr("Cannot consolidate at the current fee rate. Check the fees and available notes."));
        } else {
            CAmount fees{0};
            for (const auto& batch : preview.batches) fees += batch.fee;
            const auto counts = QStringLiteral("%1 → %2").arg(preview.note_count).arg(preview.remaining_notes);
            const auto summary = tr("Private notes: %1").arg(counts) + "\n" +
                                 tr("Transactions to your own wallet: %1").arg(preview.batches.size()) + "\n" +
                                 tr("Total consolidation fees: %1").arg(NitoUnits::formatWithUnit(unit, fees));
            details->setText(summary);
            review = std::make_shared<ConsolidationReview>(ConsolidationReview{grouping, std::move(preview), summary, for_payment});
        }
        add_choice(tr("Continue"), "consolidateNotes", Consolidate)->setEnabled(bool(review));
    }
    auto* cancel = new QPushButton(tr("Cancel"), box);
    connect(cancel, &QPushButton::clicked, box, &QDialog::reject);
    layout->addWidget(cancel, 0, Qt::AlignRight);
    cancel->setDefault(true);
    cancel->setFocus();
    box->resize(width, layout->totalHeightForWidth(width));
    m_private_review = box;
    connect(box, &QDialog::finished, this, [this, box, value = plan.maximum - other_amount,
                                            target = QPointer<SendCoinsEntry>{entry}, review](int result) {
        if (m_private_review != box) return;
        m_private_review = nullptr;
        if (!m_model_guard || m_prepare_task || !model->privateTxUiEnabled() || !ui->checkBoxUsePrivateBalance->isChecked()) return;
        if (result == UseMaximum && target) {
            target->checkSubtractFeeFromAmount();
            target->setAmount(value);
        } else if (result == Consolidate && review && allowsConsolidation()) {
            confirmConsolidation(review);
        }
    });
    box->open();
    return true;
}

void SendCoinsDialog::confirmConsolidation(const std::shared_ptr<ConsolidationReview>& review)
{
    auto* confirmation = new SendConfirmationDialog(tr("Confirm consolidation"),
        tr("The wallet will sign each transfer to itself. No recipient will be paid."),
        review->summary, {}, SEND_CONFIRM_DELAY, true, false, this, tr("Sign and send"));
    confirmation->setObjectName("confirmConsolidation");
    confirmation->setTextFormat(Qt::PlainText);
    confirmation->setAttribute(Qt::WA_DeleteOnClose);
    m_private_review = confirmation;
    connect(confirmation, &QDialog::finished, this, [this, confirmation, review](int result) {
        if (m_private_review != confirmation) return;
        m_private_review = nullptr;
        auto* yes = confirmation->button(QMessageBox::Yes);
        if (result != QMessageBox::Yes || confirmation->clickedButton() != yes || !yes->isEnabled() ||
            !allowsConsolidation() || m_prepare_task || m_consolidation) return;
        fNewRecipientAllowed = false;
        const QPointer<SendCoinsDialog> guard{this};
        const auto revision = m_form_revision;
        auto unlock = model->requestUnlockContext();
        if (!guard || !m_model_guard || revision != m_form_revision) return;
        if (!unlock->isValid()) {
            fNewRecipientAllowed = true;
            return;
        }
        // Unlocking can run an event loop. Recheck every approved batch and
        // fee before creating the first proof.
        const auto current = model->planPrivateSpend({}, review->control);
        const auto& approved = review->plan;
        if (current.available != approved.available || current.note_count != approved.note_count ||
            current.needs_another_round != approved.needs_another_round ||
            current.remaining_notes != approved.remaining_notes || current.batches != approved.batches ||
            !allowsConsolidation() || m_coin_control->HasSelected() || m_coin_control->HasSelectedPrivateNotes()) {
            unlock.reset();
            if (!guard || !m_model_guard || revision != m_form_revision) return;
            fNewRecipientAllowed = true;
            Q_EMIT message(tr("Private notes"), tr("The fee or selected notes changed. Review the remaining balance before trying again."), CClientUIInterface::MSG_WARNING);
            return;
        }
        m_send_unlock_context = std::move(unlock);
        m_consolidation = std::make_unique<Consolidation>(Consolidation{std::move(review->plan.batches), review->control,
            approved.needs_another_round, review->for_payment});
        m_prepare_elapsed.start();
        startConsolidationBatch();
    });
    confirmation->open();
}

void SendCoinsDialog::startConsolidationBatch()
{
    if (model->wallet().isLocked()) {
        finishConsolidation(tr("The wallet is locked. Unlock it and review the plan again before signing."));
        return;
    }
    const auto& batch = m_consolidation->batches.at(m_consolidation->submitted);
    CCoinControl control = m_consolidation->control;
    control.m_private_consolidation = false;
    control.UnSelectAll();
    control.m_allow_other_inputs = false;
    for (const auto& note : batch.notes) control.SelectPrivateNote(note);

    // Only the wallet-derived destination for this exact set of notes may
    // receive funds. Never reuse an address or amount from the payment form.
    SendCoinsRecipient self{QString::fromStdString(batch.address), {}, batch.amount, {}};
    self.fSubtractFeeFromAmount = true;
    if (!model->privateTxUiEnabled() || !model->isPrivateAddress(self.address) ||
        model->getOptionsModel()->getEnablePSBTControls() ||
        model->getAvailableBalance(&control) != batch.amount) {
        finishConsolidation(tr("The fee or selected notes changed. Review the remaining balance before trying again."));
        return;
    }
    m_current_transaction = std::make_unique<WalletModelTransaction>(QList<SendCoinsRecipient>{self});
    const auto async = model->prepareTransactionAsync(*m_current_transaction, control, m_send_unlock_context);
    if (!async.task) {
        finishConsolidation(tr("The fee or selected notes changed. Review the remaining balance before trying again."));
        return;
    }
    showPreparation(async.task);
}

void SendCoinsDialog::finishConsolidation(const QString& error)
{
    const auto summary = tr("Consolidation transactions submitted: %1 of %2.")
        .arg(m_consolidation->submitted).arg(m_consolidation->batches.size());
    const bool submitted = m_consolidation->submitted != 0;
    const bool stopped = m_consolidation->submitted < m_consolidation->batches.size();
    const bool more = m_consolidation->needs_another_round;
    const bool for_payment = m_consolidation->for_payment;
    m_consolidation.reset();
    m_current_transaction.reset();
    m_send_unlock_context.reset();
    fNewRecipientAllowed = true;
    setPreparationControlsEnabled(true);
    QStringList lines;
    if (!error.isEmpty()) lines << error;
    lines << summary;
    if (stopped) {
        lines << tr("Consolidation stopped. Transfers already submitted cannot be cancelled.");
        lines << tr("Check the transaction history before trying again.");
    }
    if (submitted && more) {
        lines << tr("Wait for all transfers to confirm, then open “Consolidate notes” again. Review the new fees before signing the next stage.");
    } else if (submitted && for_payment) {
        lines << tr("The recipient will not be paid. Wait for confirmation, then review your payment again.");
    }
    Q_EMIT message(tr("Private notes"), lines.join('\n'), error.isEmpty() ? CClientUIInterface::MSG_INFORMATION : CClientUIInterface::MSG_WARNING);
}

void SendCoinsDialog::setPreparationControlsEnabled(bool enabled)
{
    if (enabled) schedulePrivatePreview();
    else m_private_preview_timer.stop();
    ui->sendButton->setEnabled(enabled && !m_private_send_blocked);
    ui->entries->setEnabled(enabled);
    ui->frameCoinControl->setEnabled(enabled);
    ui->frameFee->setEnabled(enabled);
    ui->addButton->setEnabled(enabled);
    ui->clearButton->setEnabled(enabled);
}

void SendCoinsDialog::showPreparation(const std::shared_ptr<WalletModel::PrepareTransactionTask>& task)
{
    m_prepare_task = task;
    m_prepare_cancelled = false;
    setPreparationControlsEnabled(false);
    m_prepare_progress = new QProgressDialog({}, tr("Cancel"), 0, 0, this);
    GUIUtil::PolishProgressDialog(m_prepare_progress);
    m_prepare_progress->setWindowModality(Qt::WindowModal);
    m_prepare_progress->setMinimumDuration(0);
    m_last_elapsed_second = -1;
    updatePreparationLabel();
    connect(m_prepare_progress, &QProgressDialog::canceled, this, &SendCoinsDialog::cancelPrivatePreparation);
    m_prepare_progress->show();
    m_prepare_timer.start();
}

void SendCoinsDialog::updatePreparationLabel()
{
    const qint64 seconds = m_prepare_elapsed.elapsed() / 1000;
    if (!m_prepare_progress || seconds == m_last_elapsed_second) return;
    m_last_elapsed_second = seconds;
    const auto elapsed = QStringLiteral("%1:%2").arg(seconds / 60).arg(seconds % 60, 2, 10, QChar('0'));
    const auto step = m_consolidation
        ? tr("Consolidating private notes (%1/%2)…").arg(m_consolidation->submitted + 1).arg(m_consolidation->batches.size())
        : tr("Preparing private transaction…");
    m_prepare_progress->setLabelText(step + "\n" + tr("Elapsed time: %1").arg(elapsed));
}

void SendCoinsDialog::cancelPrivatePreparation()
{
    if (!m_prepare_task || !m_model_guard) return;
    m_prepare_cancelled = true;
    // The underlying proof cannot be stopped safely. The completed result is
    // discarded, and no confirmation or commit is permitted after cancellation.
    m_model_guard->cancelPrepareTransaction(m_prepare_task);
}

void SendCoinsDialog::pollPrivatePreparation()
{
    if (!m_prepare_task || !m_model_guard || !m_current_transaction) return;
    if (!m_model_guard->isPrepareTransactionFinished(m_prepare_task)) {
        if (!m_prepare_cancelled) updatePreparationLabel();
        return;
    }

    m_prepare_timer.stop();
    if (m_prepare_progress) {
        // close() emits canceled(), including when preparation succeeded.
        m_prepare_progress->hide();
        m_prepare_progress->deleteLater();
        m_prepare_progress = nullptr;
    }
    // finishPrepareTransaction can report a modal error. Remove progress first.
    const auto task = std::move(m_prepare_task);
    const QPointer<SendCoinsDialog> guard{this};
    const auto revision = m_form_revision;
    const auto status = m_model_guard->finishPrepareTransaction(task, *m_current_transaction, !m_consolidation);
    if (!guard || !m_model_guard || revision != m_form_revision) return;
    assert(status);
    if (m_consolidation) {
        if (m_prepare_cancelled) {
            finishConsolidation();
            return;
        }
        if (model->wallet().isLocked()) {
            finishConsolidation(tr("The wallet is locked. Unlock it and review the plan again before signing."));
            return;
        }
        if (status->status != WalletModel::OK) {
            finishConsolidation(tr("Transaction creation failed!"));
            return;
        }
        const auto& batch = m_consolidation->batches.at(m_consolidation->submitted);
        const auto& tx = m_current_transaction->getWtx();
        if (!tx || !tx->m_private_bundle || !tx->vin.empty() || !tx->vout.empty() ||
            tx->m_private_bundle->GetValueBalance() != batch.fee ||
            m_current_transaction->isPrivatePSBTDraft() || m_current_transaction->getTransactionFee() != batch.fee ||
            !model->privateTxUiEnabled()) {
            finishConsolidation(tr("The fee or selected notes changed. Review the remaining balance before trying again."));
            return;
        }
        // A synchronous coinsSent or balanceChanged listener can clear the form.
        // Keep this transaction alive and never continue a superseded plan.
        auto transaction = std::move(m_current_transaction);
        QString error;
        bool sent{false};
        try {
            sent = model->sendCoins(*transaction, &error);
        } catch (const std::exception&) {
            // A wallet database error may throw on commit. Do not retry
            // automatically or expose backend exception text to the user.
            error = tr("Transaction creation failed!");
        }
        if (!guard || !m_model_guard || revision != m_form_revision) return;
        if (!sent) {
            finishConsolidation(model->wallet().isLocked()
                ? tr("The wallet is locked. Unlock it and review the plan again before signing.")
                : tr("Transaction creation failed!"));
            return;
        }
        if (++m_consolidation->submitted == m_consolidation->batches.size()) {
            finishConsolidation();
        } else {
            startConsolidationBatch();
        }
        return;
    }
    setPreparationControlsEnabled(true);

    if (m_prepare_cancelled) {
        m_send_unlock_context.reset();
        m_current_transaction.reset();
        fNewRecipientAllowed = true;
        return;
    }

    QString question_string, informative_text, detailed_text;
    if (finalizePreparedTransaction(*status, question_string, informative_text, detailed_text)) {
        showSendConfirmation(question_string, informative_text, detailed_text);
    }
}

void SendCoinsDialog::presentPSBT(PartiallySignedTransaction& psbtx)
{
    PSBTOperationsDialog dialog(this, model, &model->clientModel());
    dialog.openWithPSBT(psbtx);
    dialog.exec();
}

bool SendCoinsDialog::signWithExternalSigner(PartiallySignedTransaction& psbtx, CMutableTransaction& mtx, bool& complete) {
    TransactionError err;
    try {
        const std::optional<uint256> private_intent_hash{psbtx.GetNitoPrivateIntentHash()};
        err = model->wallet().fillPSBT(SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/true, /*n_signed=*/nullptr, psbtx, complete, private_intent_hash);
    } catch (const std::runtime_error& e) {
        QMessageBox::critical(nullptr, tr("Sign failed"), e.what());
        return false;
    }
    if (err == TransactionError::EXTERNAL_SIGNER_NOT_FOUND) {
        //: "External signer" means using devices such as hardware wallets.
        const QString msg = tr("External signer not found");
        QMessageBox::critical(nullptr, msg, msg);
        return false;
    }
    if (err == TransactionError::EXTERNAL_SIGNER_FAILED) {
        //: "External signer" means using devices such as hardware wallets.
        const QString msg = tr("External signer failure");
        QMessageBox::critical(nullptr, msg, msg);
        return false;
    }
    if (err != TransactionError::OK) {
        tfm::format(std::cerr, "Failed to sign PSBT");
        processSendCoinsReturn(WalletModel::TransactionCreationFailed);
        return false;
    }
    // fillPSBT does not always properly finalize
    complete = FinalizeAndExtractPSBT(psbtx, mtx);
    return true;
}

bool SendCoinsDialog::fillCurrentTransactionPSBT(PartiallySignedTransaction& psbtx, bool sign, CMutableTransaction& mtx, bool& complete)
{
    assert(m_current_transaction);
    mtx = CMutableTransaction{*(m_current_transaction->getWtx())};
    if (!m_current_transaction->getPrivatePSBTRecords().empty() && mtx.m_private_bundle) {
        mtx.m_private_bundle->auth.reset();
    }

    psbtx = PartiallySignedTransaction(mtx);
    for (const auto& entry : m_current_transaction->getPrivatePSBTRecords()) {
        psbtx.m_proprietary.insert(entry);
    }

    complete = false;
    TransactionError err = model->wallet().fillPSBT(SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/true, /*n_signed=*/nullptr, psbtx, complete);
    if (err != TransactionError::OK) {
        processSendCoinsReturn(WalletModel::TransactionCreationFailed);
        return false;
    }
    if (!sign) {
        return true;
    }

    std::optional<uint256> private_intent_hash;
    try {
        private_intent_hash = psbtx.GetNitoPrivateIntentHash();
    } catch (const std::runtime_error& e) {
        QMessageBox::critical(nullptr, tr("Sign failed"), e.what());
        return false;
    }
    err = model->wallet().fillPSBT(SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, /*n_signed=*/nullptr, psbtx, complete, private_intent_hash);
    if (err != TransactionError::OK) {
        processSendCoinsReturn(WalletModel::TransactionCreationFailed);
        return false;
    }
    complete = FinalizeAndExtractPSBT(psbtx, mtx);
    if (!complete) {
        presentPSBT(psbtx);
        return false;
    }
    return true;
}

void SendCoinsDialog::sendButtonClicked([[maybe_unused]] bool checked)
{
    if (!m_model_guard || !model->getOptionsModel() || m_prepare_task || m_private_review || m_consolidation || !fNewRecipientAllowed)
        return;

    QString question_string, informative_text, detailed_text;
    if (!PrepareSendText(question_string, informative_text, detailed_text)) return;
    showSendConfirmation(question_string, informative_text, detailed_text);
}

void SendCoinsDialog::showSendConfirmation(const QString& question_string, const QString& informative_text, const QString& detailed_text)
{
    assert(m_current_transaction);

    const QString confirmation = tr("Confirm send coins");
    const bool enable_send{!model->wallet().privateKeysDisabled() || model->wallet().hasExternalSigner()};
    const bool always_show_unsigned{model->getOptionsModel()->getEnablePSBTControls()};
    auto confirmationDialog = new SendConfirmationDialog(confirmation, question_string, informative_text, detailed_text, SEND_CONFIRM_DELAY, enable_send, always_show_unsigned, this);
    confirmationDialog->setAttribute(Qt::WA_DeleteOnClose);
    // TODO: Replace QDialog::exec() with safer QDialog::show().
    const auto retval = static_cast<QMessageBox::StandardButton>(confirmationDialog->exec());

    if(retval != QMessageBox::Yes && retval != QMessageBox::Save)
    {
        m_send_unlock_context.reset();
        fNewRecipientAllowed = true;
        return;
    }

    bool send_failure = false;
    if (retval == QMessageBox::Save) {
        // "Create Unsigned" clicked
        CMutableTransaction mtx;
        PartiallySignedTransaction psbtx;
        bool complete = false;
        send_failure = !fillCurrentTransactionPSBT(psbtx, /*sign=*/false, mtx, complete);
        if (!send_failure) {
            presentPSBT(psbtx);
        }
    } else {
        // "Send" clicked
        assert(!model->wallet().privateKeysDisabled() || model->wallet().hasExternalSigner());
        bool broadcast = true;
        if (m_current_transaction->isPrivatePSBTDraft()) {
            CMutableTransaction mtx;
            PartiallySignedTransaction psbtx;
            bool complete = false;
            send_failure = !fillCurrentTransactionPSBT(psbtx, /*sign=*/true, mtx, complete);
            broadcast = complete && !send_failure;
            if (broadcast) {
                m_current_transaction->setWtx(MakeTransactionRef(mtx));
            }
        } else if (model->wallet().hasExternalSigner()) {
            CMutableTransaction mtx = CMutableTransaction{*(m_current_transaction->getWtx())};
            PartiallySignedTransaction psbtx(mtx);
            bool complete = false;
            // Always fill without signing first. This prevents an external signer
            // from being called prematurely and is not expensive.
            TransactionError err = model->wallet().fillPSBT(SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/true, /*n_signed=*/nullptr, psbtx, complete);
            assert(!complete);
            assert(err == TransactionError::OK);
            send_failure = !signWithExternalSigner(psbtx, mtx, complete);
            // Don't broadcast when user rejects it on the device or there's a failure:
            broadcast = complete && !send_failure;
            if (!send_failure) {
                // A transaction signed with an external signer is not always complete,
                // e.g. in a multisig wallet.
                if (complete) {
                    // Prepare transaction for broadcast transaction if complete
                    const CTransactionRef tx = MakeTransactionRef(mtx);
                    m_current_transaction->setWtx(tx);
                } else {
                    presentPSBT(psbtx);
                }
            }
        }

        // Broadcast the transaction, unless an external signer was used and it
        // failed, or more signatures are needed.
        if (broadcast) {
            // now send the prepared transaction
            send_failure = !model->sendCoins(*m_current_transaction);
            if (!send_failure) {
                Q_EMIT coinsSent(m_current_transaction->getWtx()->GetHash());
            }
        }
    }
    if (!send_failure) {
        accept();
        m_coin_control->UnSelectAll();
        coinControlUpdateLabels();
    }
    fNewRecipientAllowed = true;
    m_current_transaction.reset();
    m_send_unlock_context.reset();
}

void SendCoinsDialog::clear()
{
    ++m_form_revision;
    if (m_private_review) {
        auto* review = m_private_review.data();
        m_private_review = nullptr;
        review->reject();
    }
    if (m_prepare_task && m_model_guard) {
        m_prepare_timer.stop();
        m_prepare_cancelled = true;
        m_model_guard->cancelAndJoinPrepareTransaction(m_prepare_task);
        m_prepare_task.reset();
    }
    m_consolidation.reset();
    fNewRecipientAllowed = true;
    setPreparationControlsEnabled(true);
    if (m_prepare_progress) {
        m_prepare_progress->hide();
        m_prepare_progress->deleteLater();
        m_prepare_progress = nullptr;
    }
    m_current_transaction.reset();
    m_send_unlock_context.reset();

    // Clear coin control settings
    m_coin_control->UnSelectAll();
    ui->checkBoxUsePrivateBalance->setChecked(false);
    coinControlUpdateLabels();

    // Remove entries until only one left
    while(ui->entries->count())
    {
        // takeAt() transfers ownership of the layout item to the caller.
        // Schedule the entry for deletion and free the item itself, which
        // LeakSanitizer otherwise reports at shutdown.
        QLayoutItem* item = ui->entries->takeAt(0);
        if (QWidget* widget = item->widget()) {
            widget->deleteLater();
        }
        delete item;
    }
    addEntry();

    updateTabsAndLabels();
}

void SendCoinsDialog::reject()
{
    clear();
}

void SendCoinsDialog::accept()
{
    clear();
}

SendCoinsEntry *SendCoinsDialog::addEntry()
{
    SendCoinsEntry *entry = new SendCoinsEntry(platformStyle, this);
    entry->setModel(model);
    ui->entries->addWidget(entry);
    connect(entry, &SendCoinsEntry::removeEntry, this, &SendCoinsDialog::removeEntry);
    connect(entry, &SendCoinsEntry::useAvailableBalance, this, &SendCoinsDialog::useAvailableBalance);
    connect(entry, &SendCoinsEntry::payAddressChanged, this, &SendCoinsDialog::schedulePrivatePreview);
    connect(entry, &SendCoinsEntry::payAmountChanged, this, &SendCoinsDialog::coinControlUpdateLabels);
    connect(entry, &SendCoinsEntry::subtractFeeFromAmountChanged, this, &SendCoinsDialog::coinControlUpdateLabels);

    // Focus the field, so that entry can start immediately
    entry->clear();
    entry->setFocus();
    ui->scrollAreaWidgetContents->resize(ui->scrollAreaWidgetContents->sizeHint());

    // Scroll to the newly added entry on a QueuedConnection because Qt doesn't
    // adjust the scroll area and scrollbar immediately when the widget is added.
    // Invoking on a DirectConnection will only scroll to the second-to-last entry.
    QMetaObject::invokeMethod(ui->scrollArea, [this] {
        if (ui->scrollArea->verticalScrollBar()) {
            ui->scrollArea->verticalScrollBar()->setValue(ui->scrollArea->verticalScrollBar()->maximum());
        }
    }, Qt::QueuedConnection);

    updateTabsAndLabels();
    return entry;
}

void SendCoinsDialog::updateTabsAndLabels()
{
    setupTabChain(nullptr);
    coinControlUpdateLabels();
}

void SendCoinsDialog::removeEntry(SendCoinsEntry* entry)
{
    entry->hide();

    // If the last entry is about to be removed add an empty one
    if (ui->entries->count() == 1)
        addEntry();

    entry->deleteLater();

    updateTabsAndLabels();
}

QWidget *SendCoinsDialog::setupTabChain(QWidget *prev)
{
    for(int i = 0; i < ui->entries->count(); ++i)
    {
        SendCoinsEntry *entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if(entry)
        {
            prev = entry->setupTabChain(prev);
        }
    }
    QWidget::setTabOrder(prev, ui->sendButton);
    QWidget::setTabOrder(ui->sendButton, ui->clearButton);
    QWidget::setTabOrder(ui->clearButton, ui->addButton);
    return ui->addButton;
}

void SendCoinsDialog::setAddress(const QString &address)
{
    if (!fNewRecipientAllowed || m_private_review) return;
    SendCoinsEntry *entry = nullptr;
    // Replace the first entry if it is still unused
    if(ui->entries->count() == 1)
    {
        SendCoinsEntry *first = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(0)->widget());
        if(first->isClear())
        {
            entry = first;
        }
    }
    if(!entry)
    {
        entry = addEntry();
    }

    entry->setAddress(address);
}

void SendCoinsDialog::pasteEntry(const SendCoinsRecipient &rv)
{
    if (!fNewRecipientAllowed || m_private_review)
        return;

    SendCoinsEntry *entry = nullptr;
    // Replace the first entry if it is still unused
    if(ui->entries->count() == 1)
    {
        SendCoinsEntry *first = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(0)->widget());
        if(first->isClear())
        {
            entry = first;
        }
    }
    if(!entry)
    {
        entry = addEntry();
    }

    entry->setValue(rv);
    updateTabsAndLabels();
}

bool SendCoinsDialog::handlePaymentRequest(const SendCoinsRecipient &rv)
{
    if (!fNewRecipientAllowed || m_private_review) return false;
    // Just paste the entry, all pre-checks
    // are done in paymentserver.cpp.
    pasteEntry(rv);
    return true;
}

void SendCoinsDialog::setBalance(const interfaces::WalletBalances& balances)
{
    if(model && model->getOptionsModel())
    {
        CAmount transparent_balance = balances.balance;
        const bool private_active = model->privateTxUiEnabled();
        CAmount private_balance = private_active ? balances.private_balance : 0;
        CAmount balance = transparent_balance + private_balance;
        bool show_private_balances = private_active;
        if (model->wallet().hasExternalSigner()) {
            balance = transparent_balance;
            show_private_balances = false;
            ui->labelBalanceName->setText(tr("External balance:"));
        } else if (model->wallet().isLegacy() && model->wallet().privateKeysDisabled()) {
            balance = balances.watch_only_balance;
            transparent_balance = balances.watch_only_balance;
            private_balance = 0;
            show_private_balances = false;
            ui->labelBalanceName->setText(tr("Watch-only balance:"));
        } else {
            ui->labelBalanceName->setText(tr("Available:"));
        }
        ui->labelBalance->setText(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), balance));
        ui->labelTransparentBalanceName->setVisible(show_private_balances);
        ui->labelTransparentBalance->setVisible(show_private_balances);
        ui->labelPrivateBalanceName->setVisible(show_private_balances);
        ui->labelPrivateBalance->setVisible(show_private_balances);
        ui->labelTransparentBalance->setText(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), transparent_balance));
        ui->labelPrivateBalance->setText(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), private_balance));
        schedulePrivatePreview();
    }
}

void SendCoinsDialog::updatePrivateTxControls()
{
    if (!model) return;

    const bool show_private_controls = model->privateTxUiEnabled() &&
        !model->wallet().hasExternalSigner();

    if (!show_private_controls && ui->checkBoxUsePrivateBalance->isChecked()) {
        ui->checkBoxUsePrivateBalance->setChecked(false);
    }
    ui->checkBoxUsePrivateBalance->setVisible(show_private_controls);
    ui->checkBoxUsePrivateBalance->setEnabled(show_private_controls);
    if (model->getOptionsModel()) {
        ui->frameCoinControl->setVisible(model->getOptionsModel()->getCoinControlFeatures() || show_private_controls);
    }
    updateCoinControlState();
}

void SendCoinsDialog::refreshBalance()
{
    setBalance(model->getCachedBalance());
    ui->customFee->setDisplayUnit(model->getOptionsModel()->getDisplayUnit());
    updateSmartFeeLabel();
}

void SendCoinsDialog::processSendCoinsReturn(const WalletModel::SendCoinsReturn &sendCoinsReturn, const QString &msgArg)
{
    QPair<QString, CClientUIInterface::MessageBoxFlags> msgParams;
    // Default to a warning message, override if error message is needed
    msgParams.second = CClientUIInterface::MSG_WARNING;

    // This comment is specific to SendCoinsDialog usage of WalletModel::SendCoinsReturn.
    // All status values are used only in WalletModel::prepareTransaction()
    switch(sendCoinsReturn.status)
    {
    case WalletModel::InvalidAddress:
        msgParams.first = tr("The recipient address is not valid. Please recheck.");
        break;
    case WalletModel::InvalidAmount:
        msgParams.first = tr("The amount to pay must be larger than 0.");
        break;
    case WalletModel::AmountExceedsBalance:
        msgParams.first = tr("The amount exceeds your balance.");
        break;
    case WalletModel::AmountWithFeeExceedsBalance:
        msgParams.first = tr("The total exceeds your balance when the %1 transaction fee is included.").arg(msgArg);
        break;
    case WalletModel::TransactionCreationFailed:
        if (!sendCoinsReturn.reasonCommitFailed.isEmpty()) return; // Already reported by WalletModel.
        msgParams.first = tr("Transaction creation failed!");
        msgParams.second = CClientUIInterface::MSG_ERROR;
        break;
    case WalletModel::AbsurdFee:
        msgParams.first = tr("A fee higher than %1 is considered an absurdly high fee.").arg(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), model->wallet().getDefaultMaxTxFee()));
        break;
    // included to prevent a compiler warning.
    case WalletModel::OK:
    default:
        return;
    }

    Q_EMIT message(tr("Send Coins"), msgParams.first, msgParams.second);
}

void SendCoinsDialog::minimizeFeeSection(bool fMinimize)
{
    ui->labelFeeMinimized->setVisible(fMinimize);
    ui->buttonChooseFee  ->setVisible(fMinimize);
    ui->buttonMinimizeFee->setVisible(!fMinimize);
    ui->frameFeeSelection->setVisible(!fMinimize);
    ui->horizontalLayoutSmartFee->setContentsMargins(0, (fMinimize ? 0 : 6), 0, 0);
    ui->frameFee->setSizePolicy(QSizePolicy::Expanding, fMinimize ? QSizePolicy::Maximum : QSizePolicy::Expanding);
    const int minimized_height{ui->horizontalLayoutFee1->sizeHint().height() + 18};
    ui->frameFee->setMinimumHeight(fMinimize ? minimized_height : 0);
    ui->frameFee->setMaximumHeight(fMinimize ? minimized_height : QWIDGETSIZE_MAX);
    ui->frameFee->layout()->activate();
    ui->frameFee->updateGeometry();
    fFeeMinimized = fMinimize;
}

void SendCoinsDialog::on_buttonChooseFee_clicked()
{
    minimizeFeeSection(false);
}

void SendCoinsDialog::on_buttonMinimizeFee_clicked()
{
    updateFeeMinimizedLabel();
    minimizeFeeSection(true);
}

void SendCoinsDialog::useAvailableBalance(SendCoinsEntry* entry)
{
    if (!m_model_guard || m_private_review || !fNewRecipientAllowed) return;
    updateCoinControlState();
    // Include watch-only for wallets without private key
    m_coin_control->fAllowWatchOnly = model->wallet().privateKeysDisabled() && !model->wallet().hasExternalSigner();

    // Same behavior as send: if we have selected coins, only obtain their available balance.
    // Copy to avoid modifying the member's data.
    CCoinControl coin_control = *m_coin_control;
    coin_control.m_allow_other_inputs = !coin_control.HasSelected();

    // Calculate available amount to send.
    const bool private_source = coin_control.m_private_tx_source == CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    CAmount other{0};
    QList<SendCoinsRecipient> recipients;
    int target_recipient_index{-1};
    for (int i = 0; i < ui->entries->count(); ++i) {
        SendCoinsEntry* e = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if (e && !e->isHidden() && e != entry) {
            const SendCoinsRecipient recipient{e->getValue()};
            recipients.append(recipient);
            other = MoneyRange(recipient.amount) && recipient.amount <= MAX_MONEY - other
                ? other + recipient.amount : MAX_MONEY;
        } else if (e && !e->isHidden()) {
            target_recipient_index = recipients.size();
            SendCoinsRecipient recipient{e->getValue()};
            recipient.fSubtractFeeFromAmount = true;
            recipients.append(recipient);
        }
    }

    if (target_recipient_index < 0) return;
    if (private_source) {
        // Only the destination types and other recipients matter for the
        // maximum. A stale cached balance must not skip the choice of modes.
        recipients[target_recipient_index].amount = 0;
        const auto plan = model->planPrivateSpend(recipients, coin_control);
        if (reviewPrivateSpend(plan, coin_control, entry, other, /*for_payment=*/true)) return;
        if (plan.maximum - plan.fee > other) {
            entry->checkSubtractFeeFromAmount();
            entry->setAmount(plan.maximum - other);
        } else {
            entry->setAmount(0);
        }
        return;
    }
    const CAmount amount = model->getAvailableBalance(&coin_control) - other;
    if (amount > 0) {
        entry->checkSubtractFeeFromAmount();
        const CAmount single_tx_amount{model->getMaximumTransparentAmount(recipients, target_recipient_index, coin_control, amount)};
        if (single_tx_amount > 0 && single_tx_amount < amount) {
            Q_EMIT message(
                tr("Send Coins"),
                tr("The wallet has many small UTXOs. The amount was reduced to the largest value that fits in one standard transaction. Send again after confirmation to continue consolidating."),
                CClientUIInterface::MSG_INFORMATION);
        }
        entry->setAmount(single_tx_amount > 0 ? single_tx_amount : amount);
    } else {
        entry->setAmount(0);
    }
}

void SendCoinsDialog::updateFeeSectionControls()
{
    ui->confTargetSelector      ->setEnabled(ui->radioSmartFee->isChecked());
    ui->labelSmartFee           ->setEnabled(ui->radioSmartFee->isChecked());
    ui->labelSmartFee2          ->setEnabled(ui->radioSmartFee->isChecked());
    ui->labelSmartFee3          ->setEnabled(ui->radioSmartFee->isChecked());
    ui->labelFeeEstimation      ->setEnabled(ui->radioSmartFee->isChecked());
    ui->labelCustomFeeWarning   ->setEnabled(ui->radioCustomFee->isChecked());
    ui->labelCustomPerKilobyte  ->setEnabled(ui->radioCustomFee->isChecked());
    ui->customFee               ->setEnabled(ui->radioCustomFee->isChecked());
}

void SendCoinsDialog::updateFeeMinimizedLabel()
{
    if(!model || !model->getOptionsModel())
        return;

    if (ui->radioSmartFee->isChecked())
        ui->labelFeeMinimized->setText(ui->labelSmartFee->text());
    else {
        ui->labelFeeMinimized->setText(tr("%1/kvB").arg(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), ui->customFee->value())));
    }
}

void SendCoinsDialog::updateCoinControlState()
{
    if (ui->radioCustomFee->isChecked()) {
        m_coin_control->m_feerate = CFeeRate(ui->customFee->value());
    } else {
        m_coin_control->m_feerate.reset();
    }
    // Avoid using global defaults when sending money from the GUI
    // Either custom fee will be used or if not selected, the confirmation target from dropdown box
    m_coin_control->m_confirm_target = getConfTargetForIndex(ui->confTargetSelector->currentIndex());
    m_coin_control->m_signal_bip125_rbf = ui->optInRBF->isChecked();
    const auto private_tx_source = (model && model->privateTxUiEnabled() && ui->checkBoxUsePrivateBalance->isChecked())
        ? CCoinControl::PrivateTxSource::PRIVATE_NOTES
        : CCoinControl::PrivateTxSource::AUTO;
    if (m_coin_control->m_private_tx_source != private_tx_source) {
        m_coin_control->UnSelectAll();
    }
    m_coin_control->m_private_tx_source = private_tx_source;
    // A positive decision needs a fresh count from updatePrivatePreview().
    if (!allowsConsolidation()) ui->reviewConsolidation->hide();
    m_coin_control->destChange = CNoDestination();
    // Include watch-only for wallets without private key
    m_coin_control->fAllowWatchOnly = model->wallet().privateKeysDisabled() && !model->wallet().hasExternalSigner();
}

void SendCoinsDialog::updateNumberOfBlocks(int count, const QDateTime& blockDate, double nVerificationProgress, SyncType synctype, SynchronizationState sync_state) {
    if (sync_state == SynchronizationState::POST_INIT) {
        updatePrivateTxControls();
        updateSmartFeeLabel();
    }
}

void SendCoinsDialog::updateSmartFeeLabel()
{
    if(!model || !model->getOptionsModel())
        return;
    updateCoinControlState();
    m_coin_control->m_feerate.reset(); // Explicitly use only fee estimation rate for smart fee labels
    int returned_target;
    FeeReason reason;
    CFeeRate feeRate = CFeeRate(model->wallet().getMinimumFee(1000, *m_coin_control, &returned_target, &reason));

    ui->labelSmartFee->setText(tr("%1/kvB").arg(NitoUnits::formatWithUnit(model->getOptionsModel()->getDisplayUnit(), feeRate.GetFeePerK())));

    if (reason == FeeReason::FALLBACK) {
        ui->labelSmartFee2->show(); // (Smart fee not initialized yet. This usually takes a few blocks...)
        ui->labelFeeEstimation->setText("");
        ui->fallbackFeeWarningLabel->setVisible(true);
        int lightness = ui->fallbackFeeWarningLabel->palette().color(QPalette::WindowText).lightness();
        QColor warning_colour(255 - (lightness / 5), 176 - (lightness / 3), 48 - (lightness / 14));
        ui->fallbackFeeWarningLabel->setStyleSheet("QLabel { color: " + warning_colour.name() + "; }");
        ui->fallbackFeeWarningLabel->setIndent(GUIUtil::TextWidth(QFontMetrics(ui->fallbackFeeWarningLabel->font()), "x"));
    }
    else
    {
        ui->labelSmartFee2->hide();
        ui->labelFeeEstimation->setText(tr("Estimated to begin confirmation within %n block(s).", "", returned_target));
        ui->fallbackFeeWarningLabel->setVisible(false);
    }

    updateFeeMinimizedLabel();
    schedulePrivatePreview();
}

// Coin Control: copy label "Quantity" to clipboard
void SendCoinsDialog::coinControlClipboardQuantity()
{
    GUIUtil::setClipboard(ui->labelCoinControlQuantity->text());
}

// Coin Control: copy label "Amount" to clipboard
void SendCoinsDialog::coinControlClipboardAmount()
{
    GUIUtil::setClipboard(ui->labelCoinControlAmount->text().left(ui->labelCoinControlAmount->text().indexOf(" ")));
}

// Coin Control: copy label "Fee" to clipboard
void SendCoinsDialog::coinControlClipboardFee()
{
    GUIUtil::setClipboard(ui->labelCoinControlFee->text().left(ui->labelCoinControlFee->text().indexOf(" ")).replace(ASYMP_UTF8, ""));
}

// Coin Control: copy label "After fee" to clipboard
void SendCoinsDialog::coinControlClipboardAfterFee()
{
    GUIUtil::setClipboard(ui->labelCoinControlAfterFee->text().left(ui->labelCoinControlAfterFee->text().indexOf(" ")).replace(ASYMP_UTF8, ""));
}

// Coin Control: copy label "Bytes" to clipboard
void SendCoinsDialog::coinControlClipboardBytes()
{
    GUIUtil::setClipboard(ui->labelCoinControlBytes->text().replace(ASYMP_UTF8, ""));
}

// Coin Control: copy label "Change" to clipboard
void SendCoinsDialog::coinControlClipboardChange()
{
    GUIUtil::setClipboard(ui->labelCoinControlChange->text().left(ui->labelCoinControlChange->text().indexOf(" ")).replace(ASYMP_UTF8, ""));
}

// Coin Control: settings menu - coin control enabled/disabled by user
void SendCoinsDialog::coinControlFeatureChanged(bool checked)
{
    ui->frameCoinControl->setVisible(checked || (model && model->privateTxUiEnabled()));

    if (!checked && model) { // coin control features disabled
        m_coin_control = std::make_unique<CCoinControl>();
    }

    coinControlUpdateLabels();
}

// Coin Control: button inputs -> show actual coin control dialog
void SendCoinsDialog::coinControlButtonClicked()
{
    updateCoinControlState();
    auto dlg = new CoinControlDialog(*m_coin_control, model, platformStyle);
    connect(dlg, &QDialog::finished, this, &SendCoinsDialog::coinControlUpdateLabels);
    GUIUtil::ShowModalDialogAsynchronously(dlg);
}

// Coin Control: update labels
void SendCoinsDialog::coinControlUpdateLabels()
{
    if (!model || !model->getOptionsModel())
        return;

    schedulePrivatePreview();
    updateCoinControlState();

    // set pay amounts
    CoinControlDialog::payAmounts.clear();
    CoinControlDialog::fSubtractFeeFromAmount = false;

    for(int i = 0; i < ui->entries->count(); ++i)
    {
        SendCoinsEntry *entry = qobject_cast<SendCoinsEntry*>(ui->entries->itemAt(i)->widget());
        if(entry && !entry->isHidden())
        {
            SendCoinsRecipient rcp = entry->getValue();
            CoinControlDialog::payAmounts.append(rcp.amount);
            if (rcp.fSubtractFeeFromAmount)
                CoinControlDialog::fSubtractFeeFromAmount = true;
        }
    }

    if (m_coin_control->HasSelected() || m_coin_control->HasSelectedPrivateNotes())
    {
        // actual coin control calculation
        CoinControlDialog::updateLabels(*m_coin_control, model, this);

        // show coin control stats
        ui->labelCoinControlAutomaticallySelected->hide();
        ui->widgetCoinControl->show();
    }
    else
    {
        // hide coin control stats
        ui->labelCoinControlAutomaticallySelected->show();
        ui->widgetCoinControl->hide();
        ui->labelCoinControlInsuffFunds->hide();
    }
}

SendConfirmationDialog::SendConfirmationDialog(const QString& title, const QString& text, const QString& informative_text, const QString& detailed_text, int _secDelay, bool enable_send, bool always_show_unsigned, QWidget* parent, const QString& confirm_text)
    : QMessageBox(parent), secDelay(_secDelay), m_enable_send(enable_send)
{
    setIcon(QMessageBox::Question);
    setWindowTitle(title); // On macOS, the window title is ignored (as required by the macOS Guidelines).
    setText(text);
    setInformativeText(informative_text);
    setDetailedText(detailed_text);
    setStandardButtons(QMessageBox::Yes | QMessageBox::Cancel);
    if (always_show_unsigned || !enable_send) addButton(QMessageBox::Save);
    setDefaultButton(QMessageBox::Cancel);
    yesButton = button(QMessageBox::Yes);
    if (!confirm_text.isEmpty()) confirmButtonText = confirm_text;
    if (confirmButtonText.isEmpty()) {
        confirmButtonText = yesButton->text();
    }
    m_psbt_button = button(QMessageBox::Save);
    m_cancel_button = button(QMessageBox::Cancel);
    localizeButtons();
    updateButtons();
    // Reserve room for the localized action and the initial countdown.
    if (!confirm_text.isEmpty()) yesButton->setMinimumWidth(yesButton->sizeHint().width());
    countDownTimer.setTimerType(Qt::PreciseTimer);
    connect(&countDownTimer, &QTimer::timeout, this, &SendConfirmationDialog::countDown);
}

void SendConfirmationDialog::showEvent(QShowEvent* event)
{
    QMessageBox::showEvent(event);
    localizeButtons();
    updateButtons();
    QTimer::singleShot(0, this, [this] { localizeButtons(); });
    if (secDelay > 0) countDownTimer.start(1s);
}

void SendConfirmationDialog::localizeButtons()
{
    if (m_cancel_button) {
        m_cancel_button->setText(m_cancel_button_text);
    }
    if (!m_details_button) {
        for (QAbstractButton* button : buttons()) {
            const QString text = QString(button->text()).remove('&');
            if (buttonRole(button) == QMessageBox::ActionRole ||
                text.startsWith(QLatin1String("Show Details")) ||
                text.startsWith(QLatin1String("Hide Details"))) {
                m_details_button = button;
                connect(m_details_button, &QAbstractButton::clicked, this, [this] {
                    m_details_visible = !m_details_visible;
                    QTimer::singleShot(0, this, [this] {
                        if (m_details_button) {
                            m_details_button->setText(m_details_visible ? m_hide_details_button_text : m_show_details_button_text);
                        }
                    });
                });
                break;
            }
        }
    }
    if (m_details_button) {
        m_details_button->setText(m_details_visible ? m_hide_details_button_text : m_show_details_button_text);
    }
}

void SendConfirmationDialog::countDown()
{
    secDelay--;
    updateButtons();

    if(secDelay <= 0)
    {
        countDownTimer.stop();
    }
}

void SendConfirmationDialog::updateButtons()
{
    if(secDelay > 0)
    {
        yesButton->setEnabled(false);
        yesButton->setText(confirmButtonText + (m_enable_send ? (" (" + QString::number(secDelay) + ")") : QString("")));
        if (m_psbt_button) {
            m_psbt_button->setEnabled(false);
            m_psbt_button->setText(m_psbt_button_text + " (" + QString::number(secDelay) + ")");
        }
    }
    else
    {
        yesButton->setEnabled(m_enable_send);
        yesButton->setText(confirmButtonText);
        if (m_psbt_button) {
            m_psbt_button->setEnabled(true);
            m_psbt_button->setText(m_psbt_button_text);
        }
    }
}
